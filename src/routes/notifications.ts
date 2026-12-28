import { Hono } from "hono";
import { decodeCursor, encodeCursor } from "../db/queries.js";
import { loadViewerSafety } from "../db/safety.js";
import { requireAuth } from "../security/auth-middleware.js";
import type { AppBindings } from "../types.js";

/** Counts total unread and badge-unseen notifications for a user. */
async function countUnreadAndUnseen(
  db: D1Database,
  userId: string,
  hiddenActorIds: ReadonlySet<string>,
): Promise<{ unreadCount: number; unseenCount: number }> {
  const userRow = await db
    .prepare("SELECT notifications_seen_at FROM users WHERE id = ?")
    .bind(userId)
    .first<{ notifications_seen_at: string | null }>();
  const seenAt = userRow?.notifications_seen_at ?? null;
  const hidden = Array.from(hiddenActorIds);
  const excludeClause =
    hidden.length > 0 ? ` AND actor_id NOT IN (${hidden.map(() => "?").join(", ")})` : "";

  const [unreadRes, unseenRes] = await Promise.all([
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM notifications WHERE recipient_id = ? AND read = 0${excludeClause}`,
      )
      .bind(userId, ...hidden)
      .first<{ cnt: number }>(),
    seenAt !== null
      ? db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM notifications WHERE recipient_id = ? AND read = 0 AND created_at > ?${excludeClause}`,
          )
          .bind(userId, seenAt, ...hidden)
          .first<{ cnt: number }>()
      : db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM notifications WHERE recipient_id = ? AND read = 0${excludeClause}`,
          )
          .bind(userId, ...hidden)
          .first<{ cnt: number }>(),
  ]);

  return {
    unreadCount: unreadRes?.cnt ?? 0,
    unseenCount: unseenRes?.cnt ?? 0,
  };
}

/** Registers user notification feed, badge counts, seen acknowledgment, and read controls. */
export function createNotificationRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const safety = await loadViewerSafety(c.env.DB, authUser.id);
    const filter = c.req.query("filter") === "unread" ? "unread" : "all";
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = `
      SELECT n.id, n.type, n.actor_id, u.username AS actor_username, u.display_name AS actor_display_name,
             u.avatar_url AS actor_avatar_url, n.post_id, n.comment_id, n.post_snippet, n.comment_snippet,
             n.read, n.created_at
      FROM notifications n
      INNER JOIN users u ON u.id = n.actor_id
      WHERE n.recipient_id = ?`;
    const binds: unknown[] = [authUser.id];
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      sql += ` AND n.actor_id NOT IN (${hidden.map(() => "?").join(", ")})`;
      binds.push(...hidden);
    }
    if (filter === "unread") {
      sql += " AND n.read = 0";
    }
    if (cursor !== null) {
      sql += " AND (n.created_at < ? OR (n.created_at = ? AND n.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY n.created_at DESC, n.id DESC LIMIT ?";
    binds.push(limit + 1);

    const [rowsRes, counts] = await Promise.all([
      c.env.DB.prepare(sql).bind(...binds).all<{
        id: string;
        type: "like" | "repost" | "comment" | "reply" | "follow" | "mention";
        actor_id: string;
        actor_username: string;
        actor_display_name: string;
        actor_avatar_url: string | null;
        post_id: string | null;
        comment_id: string | null;
        post_snippet: string | null;
        comment_snippet: string | null;
        read: number;
        created_at: string;
      }>(),
      countUnreadAndUnseen(c.env.DB, authUser.id, safety.hiddenInFeeds),
    ]);

    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      notifications: page.map((r) => ({
        id: r.id,
        type: r.type,
        actorId: r.actor_id,
        actorUsername: r.actor_username,
        actorDisplayName: r.actor_display_name,
        actorAvatarUrl: r.actor_avatar_url ?? null,
        postId: r.post_id ?? null,
        commentId: r.comment_id ?? null,
        postSnippet: r.post_snippet ?? null,
        commentSnippet: r.comment_snippet ?? null,
        read: r.read === 1,
        createdAt: r.created_at,
      })),
      unreadCount: counts.unreadCount,
      unseenCount: counts.unseenCount,
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  app.get("/unread-count", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const safety = await loadViewerSafety(c.env.DB, authUser.id);
    const counts = await countUnreadAndUnseen(c.env.DB, authUser.id, safety.hiddenInFeeds);
    return c.json(counts);
  });

  app.post("/seen", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    await c.env.DB.prepare("UPDATE users SET notifications_seen_at = ? WHERE id = ?")
      .bind(new Date().toISOString(), authUser.id)
      .run();
    return c.json({ ok: true, unseenCount: 0 });
  });

  app.patch("/:id/read", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const id = c.req.param("id");
    await c.env.DB.prepare("UPDATE notifications SET read = 1 WHERE id = ? AND recipient_id = ?")
      .bind(id, authUser.id)
      .run();

    const row = await c.env.DB.prepare(
      `SELECT n.id, n.type, n.actor_id, u.username AS actor_username, u.display_name AS actor_display_name,
              u.avatar_url AS actor_avatar_url, n.post_id, n.comment_id, n.post_snippet, n.comment_snippet,
              n.read, n.created_at
       FROM notifications n INNER JOIN users u ON u.id = n.actor_id
       WHERE n.id = ? AND n.recipient_id = ?`,
    )
      .bind(id, authUser.id)
      .first<{
        id: string;
        type: "like" | "repost" | "comment" | "reply" | "follow" | "mention";
        actor_id: string;
        actor_username: string;
        actor_display_name: string;
        actor_avatar_url: string | null;
        post_id: string | null;
        comment_id: string | null;
        post_snippet: string | null;
        comment_snippet: string | null;
        read: number;
        created_at: string;
      }>();
    if (row === null) {
      return c.json({ error: "Notification not found." }, 404);
    }

    const safety = await loadViewerSafety(c.env.DB, authUser.id);
    const counts = await countUnreadAndUnseen(c.env.DB, authUser.id, safety.hiddenInFeeds);
    return c.json({
      ok: true,
      notification: {
        id: row.id,
        type: row.type,
        actorId: row.actor_id,
        actorUsername: row.actor_username,
        actorDisplayName: row.actor_display_name,
        actorAvatarUrl: row.actor_avatar_url ?? null,
        postId: row.post_id ?? null,
        commentId: row.comment_id ?? null,
        postSnippet: row.post_snippet ?? null,
        commentSnippet: row.comment_snippet ?? null,
        read: row.read === 1,
        createdAt: row.created_at,
      },
      unreadCount: counts.unreadCount,
      unseenCount: counts.unseenCount,
    });
  });

  app.post("/read-all", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const nowIso = new Date().toISOString();
    await Promise.all([
      c.env.DB.prepare("UPDATE notifications SET read = 1 WHERE recipient_id = ? AND read = 0")
        .bind(authUser.id)
        .run(),
      c.env.DB.prepare("UPDATE users SET notifications_seen_at = ? WHERE id = ?")
        .bind(nowIso, authUser.id)
        .run(),
    ]);
    return c.json({ ok: true, unreadCount: 0, unseenCount: 0 });
  });

  return app;
}
