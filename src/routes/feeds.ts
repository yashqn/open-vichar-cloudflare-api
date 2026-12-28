import { Hono, type Context } from "hono";
import {
  decodeCursor,
  encodeCursor,
  loadPostEngagement,
  loadQuotedPostsMap,
  POST_JOIN_SELECT,
  toPublicPost,
  type PostJoinedRow,
} from "../db/queries.js";
import { loadViewerSafety } from "../db/safety.js";
import { optionalAuth, requireAuth } from "../security/auth-middleware.js";
import type { AppBindings } from "../types.js";

/** Hydrates engagement flags and embedded quoted posts across a list of joined post rows. */
async function hydrateFeedPosts(db: D1Database, rows: readonly PostJoinedRow[], viewerId: string | null) {
  const [eng, quotedMap] = await Promise.all([
    loadPostEngagement(
      db,
      rows.map((r) => r.id),
      viewerId,
    ),
    loadQuotedPostsMap(db, rows),
  ]);
  return rows.map((row) =>
    toPublicPost(row, {
      isLiked: eng.likedIds.has(row.id),
      isShared: eng.sharedIds.has(row.id),
      isBookmarked: eng.bookmarkedIds.has(row.id),
      quotedPost: quotedMap.get(row.id) ?? null,
    }),
  );
}

/** Registers Home (random / For You), Following, Explore (latest), and Top ranked feed routes. */
export function createFeedRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/random", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const excludeRaw = c.req.query("exclude") ?? "";
    const excludeIds = excludeRaw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
      .slice(0, 200);

    let sql = POST_JOIN_SELECT;
    const whereClauses: string[] = [];
    const binds: unknown[] = [];
    if (excludeIds.length > 0) {
      whereClauses.push(`p.id NOT IN (${excludeIds.map(() => "?").join(", ")})`);
      binds.push(...excludeIds);
    }
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      whereClauses.push(`p.author_id NOT IN (${hidden.map(() => "?").join(", ")})`);
      binds.push(...hidden);
    }
    if (whereClauses.length > 0) {
      sql += ` WHERE ${whereClauses.join(" AND ")}`;
    }
    sql += " ORDER BY RANDOM() LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, viewerId),
      hasMore,
    });
  });

  app.get("/explore", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = POST_JOIN_SELECT;
    const whereClauses: string[] = [];
    const binds: unknown[] = [];
    if (cursor !== null) {
      whereClauses.push("(p.created_at < ? OR (p.created_at = ? AND p.id < ?))");
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      whereClauses.push(`p.author_id NOT IN (${hidden.map(() => "?").join(", ")})`);
      binds.push(...hidden);
    }
    if (whereClauses.length > 0) {
      sql += ` WHERE ${whereClauses.join(" AND ")}`;
    }
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, viewerId),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  app.get("/top", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

    // Uses precomputed `engagement_score` + `idx_posts_engagement` index for fast ranked queries.
    let sql = POST_JOIN_SELECT;
    const binds: unknown[] = [];
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      sql += ` WHERE p.author_id NOT IN (${hidden.map(() => "?").join(", ")})`;
      binds.push(...hidden);
    }
    sql += ` ORDER BY p.engagement_score DESC, p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`;
    binds.push(limit + 1, offset);
    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, viewerId),
      hasMore,
      nextOffset: hasMore ? offset + page.length : null,
    });
  });

  const handlePersonalFeed = async (c: Context<AppBindings>, includeSelf: boolean) => {
    const authUser = c.get("authUser")!;
    const safety = await loadViewerSafety(c.env.DB, authUser.id);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const followsRes = await c.env.DB.prepare(
      "SELECT following_id FROM follows WHERE follower_id = ?",
    )
      .bind(authUser.id)
      .all<{ following_id: string }>();

    const authorIds = followsRes.results
      .map((r) => r.following_id)
      .filter((id) => !safety.hiddenInFeeds.has(id));
    if (includeSelf) {
      authorIds.push(authUser.id);
    }
    if (authorIds.length === 0) {
      return c.json({ posts: [], nextCursor: null });
    }

    const ph = authorIds.map(() => "?").join(", ");
    let sql = `${POST_JOIN_SELECT} WHERE p.author_id IN (${ph})`;
    const binds: unknown[] = [...authorIds];
    if (cursor !== null) {
      sql += " AND (p.created_at < ? OR (p.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, authUser.id),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  };

  app.get("/home", requireAuth, (c) => handlePersonalFeed(c, true));
  app.get("/following", requireAuth, (c) => handlePersonalFeed(c, false));

  // Indexed #hashtag topic feed
  app.get("/hashtag/:tag", optionalAuth, async (c) => {
    const rawTag = (c.req.param("tag") ?? "").replace(/^#/, "").trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]{1,31}$/.test(rawTag)) {
      return c.json({ error: "Invalid hashtag." }, 400);
    }
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = `
      SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
             u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
             p.content, p.image_url, p.likes_count, p.comments_count, p.shares_count,
             p.quoted_post_id, p.quoted_comment_id, p.created_at
      FROM post_hashtags h
      INNER JOIN posts p ON p.id = h.post_id
      INNER JOIN users u ON u.id = p.author_id
      WHERE h.tag_lower = ?`;
    const binds: unknown[] = [rawTag];
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      sql += ` AND p.author_id NOT IN (${hidden.map(() => "?").join(", ")})`;
      binds.push(...hidden);
    }
    if (cursor !== null) {
      sql += " AND (p.created_at < ? OR (p.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      tag: rawTag,
      posts: await hydrateFeedPosts(c.env.DB, page, viewerId),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  // Top active hashtags across the platform
  app.get("/trending-tags", async (c) => {
    const res = await c.env.DB.prepare(
      `SELECT tag_lower AS tag, COUNT(*) AS count
       FROM post_hashtags
       GROUP BY tag_lower
       ORDER BY count DESC, MAX(created_at) DESC
       LIMIT 12`,
    ).all<{ tag: string; count: number }>();
    return c.json({
      tags: res.results.map((r) => ({ tag: r.tag, count: r.count })),
    });
  });

  // Live Admin-curated community Vichar of the Week (falls back cleanly to null)
  app.get("/featured-week", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const setting = await c.env.DB.prepare(
      "SELECT value, updated_at FROM platform_settings WHERE key = 'featured_week_post_id'",
    ).first<{ value: string | null; updated_at: string }>();
    if (!setting?.value) {
      return c.json({ post: null, updatedAt: null });
    }
    const row = await c.env.DB.prepare(`${POST_JOIN_SELECT} WHERE p.id = ?`)
      .bind(setting.value)
      .first<PostJoinedRow>();
    if (row === null) {
      return c.json({ post: null, updatedAt: null });
    }
    const hydrated = await hydrateFeedPosts(c.env.DB, [row], viewerId);
    return c.json({ post: hydrated[0] ?? null, updatedAt: setting.updated_at });
  });

  return app;
}
