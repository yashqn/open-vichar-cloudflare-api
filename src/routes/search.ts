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
import { optionalAuth } from "../security/auth-middleware.js";
import type { AppBindings } from "../types.js";

/** Escapes SQLite LIKE wildcards (`%`, `_`, `\`) so user input is matched literally. */
function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, "\\$&");
}

/** Registers global profile and multi-word post search (`GET /api/search`). */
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

      const followingIds = new Set<string>();
      if (viewerId !== null && rowsRes.results.length > 0) {
        const ph = rowsRes.results.map(() => "?").join(", ");
        const fRes = await c.env.DB.prepare(
          `SELECT following_id FROM follows WHERE follower_id = ? AND following_id IN (${ph})`,
        )
          .bind(viewerId, ...rowsRes.results.map((u) => u.id))
          .all<{ following_id: string }>();
        for (const r of fRes.results) followingIds.add(r.following_id);
      }

      users = rowsRes.results.map((u) =>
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
        const clauses = words.map(() => "LOWER(p.content) LIKE ? ESCAPE '\\'").join(" AND ");
        const binds: unknown[] = words.map((w) => `%${escapeLike(w)}%`);
        binds.push(limit);
        const rowsRes = await c.env.DB.prepare(
          `${POST_JOIN_SELECT} WHERE ${clauses} ORDER BY p.created_at DESC, p.id DESC LIMIT ?`,
        )
          .bind(...binds)
          .all<PostJoinedRow>();

        const [eng, quotedMap] = await Promise.all([
          loadPostEngagement(
            c.env.DB,
            rowsRes.results.map((r) => r.id),
            viewerId,
          ),
          loadQuotedPostsMap(c.env.DB, rowsRes.results),
        ]);
        posts = rowsRes.results.map((row) =>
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
