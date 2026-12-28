import { Hono } from "hono";
import {
  loadPostEngagement,
  loadQuotedPostsMap,
  POST_JOIN_SELECT,
  toPublicPost,
  toPublicUser,
  type PostJoinedRow,
  type UserRow,
} from "../db/queries.js";
import { loadViewerSafety } from "../db/safety.js";
import { optionalAuth } from "../security/auth-middleware.js";
import type { AppBindings } from "../types.js";

/** Escapes SQLite LIKE wildcards (`%`, `_`, `\`) so user input is matched literally. */
function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, "\\$&");
}

/**
 * Builds a safe SQLite FTS5 `MATCH` prefix query from search words (e.g. `"open"* AND "vichar"*`).
 * Returns `null` if no alphanumeric/Unicode tokens are present so the caller falls back to LIKE.
 */
function buildFtsMatchQuery(words: readonly string[]): string | null {
  const tokens = words
    .map((word) => word.replace(/[^\p{L}\p{N}_]+/gu, "").trim())
    .filter((token) => token.length >= 2);
  if (tokens.length === 0) {
    return null;
  }
  return tokens.map((token) => `"${token}"*`).join(" AND ");
}

/** Registers global profile and indexed FTS5 multi-word post search (`GET /api/search`). */
export function createSearchRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/", optionalAuth, async (c) => {
    const q = (c.req.query("q") ?? "").trim();
    if (q.length === 0 || q.length > 120) {
      return c.json({ error: "Search query must be between 1 and 120 characters." }, 400);
    }
    const type = c.req.query("type") ?? "all";
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);

    let users: ReturnType<typeof toPublicUser>[] = [];
    let posts: ReturnType<typeof toPublicPost>[] = [];

    if (type === "all" || type === "users") {
      const pattern = `%${escapeLike(q.toLowerCase())}%`;
      const rowsRes = await c.env.DB.prepare(
        `SELECT * FROM users
         WHERE username_lower LIKE ? ESCAPE '\\' OR LOWER(display_name) LIKE ? ESCAPE '\\'
         ORDER BY followers_count DESC, created_at DESC LIMIT ?`,
      )
        .bind(pattern, pattern, limit)
        .all<UserRow>();

      const visibleUsers = rowsRes.results.filter((u) => !safety.blockedEitherWay.has(u.id));
      const followingIds = new Set<string>();
      if (viewerId !== null && visibleUsers.length > 0) {
        const ph = visibleUsers.map(() => "?").join(", ");
        const fRes = await c.env.DB.prepare(
          `SELECT following_id FROM follows WHERE follower_id = ? AND following_id IN (${ph})`,
        )
          .bind(viewerId, ...visibleUsers.map((u) => u.id))
          .all<{ following_id: string }>();
        for (const r of fRes.results) followingIds.add(r.following_id);
      }

      users = visibleUsers.map((u) =>
        toPublicUser(u, viewerId !== null ? followingIds.has(u.id) : undefined),
      );
    }

    if (type === "all" || type === "posts") {
      const words = q
        .split(/\s+/)
        .map((w) => w.trim().toLowerCase())
        .filter((w) => w.length > 0)
        .slice(0, 6);

      if (words.length > 0) {
        let matchedRows: PostJoinedRow[] = [];
        const ftsQuery = buildFtsMatchQuery(words);

        if (ftsQuery !== null) {
          try {
            const ftsRes = await c.env.DB.prepare(
              `SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
                      u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
                      p.content, p.image_url, p.likes_count, p.comments_count, p.shares_count,
                      p.quoted_post_id, p.quoted_comment_id, p.created_at
               FROM posts_fts
               INNER JOIN posts p ON p.id = posts_fts.post_id
               INNER JOIN users u ON u.id = p.author_id
               WHERE posts_fts MATCH ?
               ORDER BY p.engagement_score DESC, p.created_at DESC, p.id DESC
               LIMIT ?`,
            )
              .bind(ftsQuery, limit)
              .all<PostJoinedRow>();
            matchedRows = ftsRes.results;
          } catch {
            matchedRows = [];
          }
        }

        // Fall back to escaped LIKE for substring/symbol queries or empty FTS matches.
        if (matchedRows.length === 0) {
          const clauses = words.map(() => "LOWER(p.content) LIKE ? ESCAPE '\\'").join(" AND ");
          const binds: unknown[] = words.map((w) => `%${escapeLike(w)}%`);
          binds.push(limit);
          const rowsRes = await c.env.DB.prepare(
            `${POST_JOIN_SELECT} WHERE ${clauses} ORDER BY p.engagement_score DESC, p.created_at DESC, p.id DESC LIMIT ?`,
          )
            .bind(...binds)
            .all<PostJoinedRow>();
          matchedRows = rowsRes.results;
        }

        if (safety.hiddenInFeeds.size > 0) {
          matchedRows = matchedRows.filter((row) => !safety.hiddenInFeeds.has(row.author_id));
        }

        const [eng, quotedMap] = await Promise.all([
          loadPostEngagement(
            c.env.DB,
            matchedRows.map((r) => r.id),
            viewerId,
          ),
          loadQuotedPostsMap(c.env.DB, matchedRows),
        ]);
        posts = matchedRows.map((row) =>
          toPublicPost(row, {
            isLiked: eng.likedIds.has(row.id),
            isShared: eng.sharedIds.has(row.id),
            isBookmarked: eng.bookmarkedIds.has(row.id),
            quotedPost: quotedMap.get(row.id) ?? null,
          }),
        );
      }
    }

    return c.json({ query: q, users, posts });
  });

  return app;
}
