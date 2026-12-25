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
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const excludeRaw = c.req.query("exclude") ?? "";
    const excludeIds = excludeRaw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
      .slice(0, 200);

    let sql = POST_JOIN_SELECT;
    const binds: unknown[] = [];
    if (excludeIds.length > 0) {
      sql += ` WHERE p.id NOT IN (${excludeIds.map(() => "?").join(", ")})`;
      binds.push(...excludeIds);
    }
    sql += " ORDER BY RANDOM() LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, c.get("authUser")?.id ?? null),
      hasMore,
    });
  });

  app.get("/explore", optionalAuth, async (c) => {
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = POST_JOIN_SELECT;
    const binds: unknown[] = [];
    if (cursor !== null) {
      sql += " WHERE (p.created_at < ? OR (p.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, c.get("authUser")?.id ?? null),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  app.get("/top", optionalAuth, async (c) => {
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

    // Uses precomputed `engagement_score` + `idx_posts_engagement` index for fast ranked queries.
    const sql = `${POST_JOIN_SELECT}
      ORDER BY p.engagement_score DESC, p.created_at DESC, p.id DESC
      LIMIT ? OFFSET ?`;
    const rowsRes = await c.env.DB.prepare(sql).bind(limit + 1, offset).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;

    return c.json({
      posts: await hydrateFeedPosts(c.env.DB, page, c.get("authUser")?.id ?? null),
      hasMore,
      nextOffset: hasMore ? offset + page.length : null,
    });
  });

  const handlePersonalFeed = async (c: Context<AppBindings>, includeSelf: boolean) => {
    const authUser = c.get("authUser")!;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const followsRes = await c.env.DB.prepare(
      "SELECT following_id FROM follows WHERE follower_id = ?",
    )
      .bind(authUser.id)
      .all<{ following_id: string }>();

    const authorIds = followsRes.results.map((r) => r.following_id);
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

  return app;
}
