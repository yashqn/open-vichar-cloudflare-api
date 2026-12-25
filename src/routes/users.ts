import { Hono, type Context } from "hono";
import {
  createNotification,
  decodeCursor,
  encodeCursor,
  loadPostEngagement,
  loadQuotedPostsMap,
  POST_JOIN_SELECT,
  toPublicPost,
  toPublicUser,
  type PostJoinedRow,
  type UserRow,
} from "../db/queries.js";
import {
  enforceRateLimit,
  optionalAuth,
  requireAuth,
  resolveUserAuthorization,
} from "../security/auth-middleware.js";
import {
  getAccessTtlSeconds,
  getRefreshTtlSeconds,
  writeAccessCookie,
  writeAuthCookies,
} from "../security/cookies.js";
import {
  generateId,
  generateOpaqueToken,
  hashPassword,
  sha256Hex,
  signAccessToken,
  verifyPassword,
} from "../security/crypto.js";
import { changePasswordBodySchema, updateProfileBodySchema } from "../security/sanitize.js";
import { detectCountryFromRequest } from "../security/geo.js";
import type { AppBindings } from "../types.js";

/** Hydrates follow status for a batch of users relative to the signed-in viewer. */
async function loadFollowingSet(
  db: D1Database,
  viewerId: string | null,
  targetIds: readonly string[],
): Promise<Set<string>> {
  const following = new Set<string>();
  if (viewerId === null || targetIds.length === 0) {
    return following;
  }
  const ph = targetIds.map(() => "?").join(", ");
  const res = await db
    .prepare(`SELECT following_id FROM follows WHERE follower_id = ? AND following_id IN (${ph})`)
    .bind(viewerId, ...targetIds)
    .all<{ following_id: string }>();
  for (const r of res.results) following.add(r.following_id);
  return following;
}

/** Registers user directory, profiles, follow graph, profile editing, likes, bookmarks, and tabs. */
export function createUserRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const rowsRes = await c.env.DB.prepare("SELECT * FROM users ORDER BY created_at DESC LIMIT 12").all<UserRow>();
    const following = await loadFollowingSet(
      c.env.DB,
      viewerId,
      rowsRes.results.map((u) => u.id),
    );
    return c.json({
      users: rowsRes.results.map((u) =>
        toPublicUser(u, viewerId !== null ? following.has(u.id) : undefined),
      ),
    });
  });

  app.get("/top", optionalAuth, async (c) => {
    const viewerId = c.get("authUser")?.id ?? null;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

    const rowsRes = await c.env.DB.prepare(
      "SELECT * FROM users ORDER BY followers_count DESC, posts_count DESC, created_at DESC LIMIT ? OFFSET ?",
    )
      .bind(limit + 1, offset)
      .all<UserRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const following = await loadFollowingSet(
      c.env.DB,
      viewerId,
      page.map((u) => u.id),
    );

    return c.json({
      users: page.map((u) => toPublicUser(u, viewerId !== null ? following.has(u.id) : undefined)),
      hasMore,
      nextOffset: hasMore ? offset + page.length : null,
    });
  });

  app.patch("/me", requireAuth, async (c) => {
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = updateProfileBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const authUser = c.get("authUser")!;
    const existing = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    if (existing === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const nowIso = new Date().toISOString();
    let nextUsername = existing.username;
    let nextUsernameLower = existing.username_lower;
    let usernameChanged = false;
    let usernameChangesCount = existing.username_changes_count;
    let lastUsernameChangedAt = existing.last_username_changed_at;

    if (parsed.data.username !== undefined && parsed.data.username !== existing.username) {
      const candidateLower = parsed.data.username.toLowerCase();
      if (candidateLower !== existing.username_lower) {
        const clash = await c.env.DB.prepare(
          "SELECT id FROM users WHERE username_lower = ? AND id != ?",
        )
          .bind(candidateLower, authUser.id)
          .first();
        if (clash !== null) {
          return c.json({ error: "Username is already taken." }, 409);
        }
      }
      nextUsername = parsed.data.username;
      nextUsernameLower = candidateLower;
      usernameChanged = true;
      usernameChangesCount += 1;
      lastUsernameChangedAt = nowIso;
    }

    // Always derive account country from edge IP metadata when available (non-spoofable).
    const detectedCountry = detectCountryFromRequest(c.req.raw);
    const nextCountry =
      detectedCountry ?? (parsed.data.country !== undefined ? parsed.data.country : existing.country);

    await c.env.DB.prepare(
      `UPDATE users SET
         username = ?, username_lower = ?, display_name = ?, bio = ?,
         dob = ?, location = ?, country = ?, website = ?,
         username_changes_count = ?, last_username_changed_at = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(
        nextUsername,
        nextUsernameLower,
        parsed.data.displayName ?? existing.display_name,
        parsed.data.bio ?? existing.bio,
        parsed.data.dob !== undefined ? parsed.data.dob : existing.dob,
        parsed.data.location !== undefined ? parsed.data.location : existing.location,
        nextCountry,
        parsed.data.website !== undefined ? parsed.data.website : existing.website,
        usernameChangesCount,
        lastUsernameChangedAt,
        nowIso,
        authUser.id,
      )
      .run();

    if (usernameChanged) {
      await c.env.DB.prepare(
        "UPDATE comments SET parent_author_username = ? WHERE parent_author_username = ?",
      )
        .bind(nextUsername, existing.username)
        .run();
      const freshAccess = await signAccessToken(
        { id: authUser.id, username: nextUsername },
        c.env.JWT_ACCESS_SECRET,
        getAccessTtlSeconds(c.env),
      );
      writeAccessCookie(c, freshAccess);
    }

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
    return c.json({
      user: toPublicUser(updated ?? existing, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/me/password", requireAuth, async (c) => {
    if (!(await enforceRateLimit(c, "auth:change-pw", 10, 60))) {
      return c.json({ error: "Too many password change attempts." }, 429);
    }
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = changePasswordBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const authUser = c.get("authUser")!;
    const user = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    if (!(await verifyPassword(user.password_hash, parsed.data.currentPassword))) {
      return c.json({ error: "Current password is incorrect." }, 400);
    }
    if (parsed.data.currentPassword === parsed.data.newPassword) {
      return c.json({ error: "New password must be different from your current password." }, 400);
    }

    const nowIso = new Date().toISOString();
    const newHash = await hashPassword(parsed.data.newPassword);
    await Promise.all([
      c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(newHash, nowIso, authUser.id)
        .run(),
      c.env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(nowIso, authUser.id)
        .run(),
    ]);

    const accessToken = await signAccessToken(
      { id: user.id, username: user.username },
      c.env.JWT_ACCESS_SECRET,
      getAccessTtlSeconds(c.env),
    );
    const refreshToken = generateOpaqueToken();
    const expiresAt = new Date(Date.now() + getRefreshTtlSeconds(c.env) * 1000).toISOString();
    await c.env.DB.prepare(
      `INSERT INTO refresh_tokens (id, token_hash, user_id, family_id, revoked_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, NULL, ?, ?)`,
    )
      .bind(generateId(), await sha256Hex(refreshToken), user.id, generateId(), expiresAt, nowIso)
      .run();

    writeAuthCookies(c, accessToken, refreshToken);
    return c.json({ ok: true });
  });

  const handleMyCollectionPosts = async (
    c: Context<AppBindings>,
    table: "likes" | "bookmarks",
  ) => {
    const authUser = c.get("authUser")!;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = `
      SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
             u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
             p.content, p.likes_count, p.comments_count, p.shares_count,
             p.quoted_post_id, p.quoted_comment_id, p.created_at,
             rel.created_at AS rel_created_at
      FROM ${table} rel
      INNER JOIN posts p ON p.id = rel.post_id
      INNER JOIN users u ON u.id = p.author_id
      WHERE rel.user_id = ?`;
    const binds: unknown[] = [authUser.id];
    if (cursor !== null) {
      sql += " AND (rel.created_at < ? OR (rel.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY rel.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql)
      .bind(...binds)
      .all<PostJoinedRow & { rel_created_at: string }>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const [eng, quotedMap] = await Promise.all([
      loadPostEngagement(
        c.env.DB,
        page.map((r) => r.id),
        authUser.id,
      ),
      loadQuotedPostsMap(c.env.DB, page),
    ]);
    const last = page[page.length - 1];
    return c.json({
      posts: page.map((row) =>
        toPublicPost(row, {
          isLiked: eng.likedIds.has(row.id),
          isShared: eng.sharedIds.has(row.id),
          isBookmarked: eng.bookmarkedIds.has(row.id),
          quotedPost: quotedMap.get(row.id) ?? null,
        }),
      ),
      nextCursor: hasMore && last ? encodeCursor(last.rel_created_at, last.id) : null,
    });
  };

  app.get("/me/likes", requireAuth, (c) => handleMyCollectionPosts(c, "likes"));
  app.get("/me/bookmarks", requireAuth, (c) => handleMyCollectionPosts(c, "bookmarks"));

  // Saved (bookmarked) replies for the signed-in user
  app.get("/me/bookmarked-replies", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = `
      SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
             cm.author_id, au.username AS author_username, au.display_name AS author_display_name,
             au.avatar_url AS author_avatar_url, au.is_verified AS author_is_verified,
             cm.content, cm.created_at, cb.created_at AS saved_at,
             pu.username AS post_author_username, pu.display_name AS post_author_display_name,
             p.content AS post_content
      FROM comment_bookmarks cb
      INNER JOIN comments cm ON cm.id = cb.comment_id
      INNER JOIN users au ON au.id = cm.author_id
      LEFT JOIN posts p ON p.id = cm.post_id
      LEFT JOIN users pu ON pu.id = p.author_id
      WHERE cb.user_id = ?`;
    const binds: unknown[] = [authUser.id];
    if (cursor !== null) {
      sql += " AND (cb.created_at < ? OR (cb.created_at = ? AND cm.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY cb.created_at DESC, cm.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<{
      id: string;
      post_id: string;
      parent_comment_id: string | null;
      parent_author_username: string | null;
      depth: number;
      author_id: string;
      author_username: string;
      author_display_name: string;
      author_avatar_url: string | null;
      author_is_verified: number;
      content: string;
      created_at: string;
      saved_at: string;
      post_author_username: string | null;
      post_author_display_name: string | null;
      post_content: string | null;
    }>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      replies: page.map((r) => ({
        id: r.id,
        postId: r.post_id,
        parentCommentId: r.parent_comment_id ?? null,
        parentAuthorUsername: r.parent_author_username ?? null,
        depth: r.depth,
        authorId: r.author_id,
        authorUsername: r.author_username,
        authorDisplayName: r.author_display_name,
        authorAvatarUrl: r.author_avatar_url ?? null,
        authorIsVerified: r.author_is_verified === 1,
        content: r.content,
        createdAt: r.created_at,
        postAuthorUsername: r.post_author_username ?? null,
        postAuthorDisplayName: r.post_author_display_name ?? null,
        postContentSnippet: r.post_content ? r.post_content.slice(0, 140) : null,
      })),
      nextCursor: hasMore && last ? encodeCursor(last.saved_at, last.id) : null,
    });
  });

  // Public profile lookup
  app.get("/:username", optionalAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const user = await c.env.DB.prepare("SELECT * FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<UserRow>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const isOwner = viewerId === user.id;
    const [repostsRes, replyRepostsRes, repliesRes, likesRes, bookmarksRes, replyBookmarksRes, followRow] =
      await Promise.all([
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM shares WHERE user_id = ?")
          .bind(user.id)
          .first<{ cnt: number }>(),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM comment_reposts WHERE user_id = ?")
          .bind(user.id)
          .first<{ cnt: number }>(),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM comments WHERE author_id = ?")
          .bind(user.id)
          .first<{ cnt: number }>(),
        isOwner
          ? c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM likes WHERE user_id = ?")
              .bind(user.id)
              .first<{ cnt: number }>()
          : Promise.resolve(null),
        isOwner
          ? c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM bookmarks WHERE user_id = ?")
              .bind(user.id)
              .first<{ cnt: number }>()
          : Promise.resolve(null),
        isOwner
          ? c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM comment_bookmarks WHERE user_id = ?")
              .bind(user.id)
              .first<{ cnt: number }>()
          : Promise.resolve(null),
        viewerId !== null && !isOwner
          ? c.env.DB.prepare("SELECT 1 AS ok FROM follows WHERE follower_id = ? AND following_id = ?")
              .bind(viewerId, user.id)
              .first()
          : Promise.resolve(null),
      ]);

    const authz = isOwner ? await resolveUserAuthorization(c.env.DB, user.id) : null;
    return c.json({
      user: toPublicUser(user, viewerId !== null ? followRow !== null : undefined, {
        includePrivateEmail: isOwner,
        repostsCount: (repostsRes?.cnt ?? 0) + (replyRepostsRes?.cnt ?? 0),
        repliesCount: repliesRes?.cnt ?? 0,
        ...(isOwner
          ? {
              likesCount: likesRes?.cnt ?? 0,
              bookmarksCount: (bookmarksRes?.cnt ?? 0) + (replyBookmarksRes?.cnt ?? 0),
            }
          : {}),
        ...(authz ? { roles: authz.roles, permissions: authz.permissions } : {}),
      }),
    });
  });

  app.get("/:username/posts", optionalAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const user = await c.env.DB.prepare("SELECT id, pinned_post_id FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<{ id: string; pinned_post_id: string | null }>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    let pinnedRow: PostJoinedRow | null = null;
    if (cursor === null && user.pinned_post_id) {
      pinnedRow = await c.env.DB.prepare(`${POST_JOIN_SELECT} WHERE p.id = ? AND p.author_id = ?`)
        .bind(user.pinned_post_id, user.id)
        .first<PostJoinedRow>();
    }

    let sql = `${POST_JOIN_SELECT} WHERE p.author_id = ?`;
    const binds: unknown[] = [user.id];
    if (user.pinned_post_id) {
      sql += " AND p.id != ?";
      binds.push(user.pinned_post_id);
    }
    if (cursor !== null) {
      sql += " AND (p.created_at < ? OR (p.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<PostJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const rest = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const combined = pinnedRow ? [pinnedRow, ...rest] : rest;

    const [eng, quotedMap] = await Promise.all([
      loadPostEngagement(
        c.env.DB,
        combined.map((r) => r.id),
        viewerId,
      ),
      loadQuotedPostsMap(c.env.DB, combined),
    ]);
    const last = rest[rest.length - 1];

    return c.json({
      posts: combined.map((row) =>
        toPublicPost(row, {
          isLiked: eng.likedIds.has(row.id),
          isShared: eng.sharedIds.has(row.id),
          isBookmarked: eng.bookmarkedIds.has(row.id),
          isPinned: user.pinned_post_id === row.id,
          quotedPost: quotedMap.get(row.id) ?? null,
        }),
      ),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  app.get("/:username/reposts", optionalAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const user = await c.env.DB.prepare(
      "SELECT id, username, display_name FROM users WHERE username_lower = ?",
    )
      .bind(username.toLowerCase())
      .first<{ id: string; username: string; display_name: string }>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    let sql = `
      SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
             u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
             p.content, p.likes_count, p.comments_count, p.shares_count,
             p.quoted_post_id, p.quoted_comment_id, p.created_at,
             s.created_at AS reposted_at
      FROM shares s
      INNER JOIN posts p ON p.id = s.post_id
      INNER JOIN users u ON u.id = p.author_id
      WHERE s.user_id = ?`;
    const binds: unknown[] = [user.id];
    if (cursor !== null) {
      sql += " AND (s.created_at < ? OR (s.created_at = ? AND p.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY s.created_at DESC, p.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql)
      .bind(...binds)
      .all<PostJoinedRow & { reposted_at: string }>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const [eng, quotedMap] = await Promise.all([
      loadPostEngagement(
        c.env.DB,
        page.map((r) => r.id),
        viewerId,
      ),
      loadQuotedPostsMap(c.env.DB, page),
    ]);
    const last = page[page.length - 1];

    return c.json({
      reposts: page.map((row) => ({
        repostedAt: row.reposted_at,
        repostedByUsername: user.username,
        repostedByDisplayName: user.display_name,
        post: toPublicPost(row, {
          isLiked: eng.likedIds.has(row.id),
          isShared: eng.sharedIds.has(row.id),
          isBookmarked: eng.bookmarkedIds.has(row.id),
          quotedPost: quotedMap.get(row.id) ?? null,
        }),
      })),
      nextCursor: hasMore && last ? encodeCursor(last.reposted_at, last.id) : null,
    });
  });

  app.get("/:username/reposted-replies", optionalAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const user = await c.env.DB.prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<{ id: string }>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    let sql = `
      SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
             cm.author_id, au.username AS author_username, au.display_name AS author_display_name,
             au.avatar_url AS author_avatar_url, au.is_verified AS author_is_verified,
             cm.content, cm.created_at, cr.created_at AS reposted_at,
             pu.username AS post_author_username, pu.display_name AS post_author_display_name,
             p.content AS post_content
      FROM comment_reposts cr
      INNER JOIN comments cm ON cm.id = cr.comment_id
      INNER JOIN users au ON au.id = cm.author_id
      LEFT JOIN posts p ON p.id = cm.post_id
      LEFT JOIN users pu ON pu.id = p.author_id
      WHERE cr.user_id = ?`;
    const binds: unknown[] = [user.id];
    if (cursor !== null) {
      sql += " AND (cr.created_at < ? OR (cr.created_at = ? AND cm.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY cr.created_at DESC, cm.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<{
      id: string;
      post_id: string;
      parent_comment_id: string | null;
      parent_author_username: string | null;
      depth: number;
      author_id: string;
      author_username: string;
      author_display_name: string;
      author_avatar_url: string | null;
      author_is_verified: number;
      content: string;
      created_at: string;
      reposted_at: string;
      post_author_username: string | null;
      post_author_display_name: string | null;
      post_content: string | null;
    }>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      replies: page.map((r) => ({
        id: r.id,
        postId: r.post_id,
        parentCommentId: r.parent_comment_id ?? null,
        parentAuthorUsername: r.parent_author_username ?? null,
        depth: r.depth,
        authorId: r.author_id,
        authorUsername: r.author_username,
        authorDisplayName: r.author_display_name,
        authorAvatarUrl: r.author_avatar_url ?? null,
        authorIsVerified: r.author_is_verified === 1,
        content: r.content,
        createdAt: r.created_at,
        postAuthorUsername: r.post_author_username ?? null,
        postAuthorDisplayName: r.post_author_display_name ?? null,
        postContentSnippet: r.post_content ? r.post_content.slice(0, 140) : null,
      })),
      nextCursor: hasMore && last ? encodeCursor(last.reposted_at, last.id) : null,
    });
  });

  app.get("/:username/replies", optionalAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const user = await c.env.DB.prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<{ id: string }>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    let sql = `
      SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
             cm.author_id, au.username AS author_username, au.display_name AS author_display_name,
             au.avatar_url AS author_avatar_url, au.is_verified AS author_is_verified,
             cm.content, cm.created_at,
             pu.username AS post_author_username, pu.display_name AS post_author_display_name,
             p.content AS post_content
      FROM comments cm
      INNER JOIN users au ON au.id = cm.author_id
      LEFT JOIN posts p ON p.id = cm.post_id
      LEFT JOIN users pu ON pu.id = p.author_id
      WHERE cm.author_id = ?`;
    const binds: unknown[] = [user.id];
    if (cursor !== null) {
      sql += " AND (cm.created_at < ? OR (cm.created_at = ? AND cm.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY cm.created_at DESC, cm.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<{
      id: string;
      post_id: string;
      parent_comment_id: string | null;
      parent_author_username: string | null;
      depth: number;
      author_id: string;
      author_username: string;
      author_display_name: string;
      author_avatar_url: string | null;
      author_is_verified: number;
      content: string;
      created_at: string;
      post_author_username: string | null;
      post_author_display_name: string | null;
      post_content: string | null;
    }>();

    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const last = page[page.length - 1];

    return c.json({
      replies: page.map((r) => ({
        id: r.id,
        postId: r.post_id,
        parentCommentId: r.parent_comment_id ?? null,
        parentAuthorUsername: r.parent_author_username ?? null,
        depth: r.depth,
        authorId: r.author_id,
        authorUsername: r.author_username,
        authorDisplayName: r.author_display_name,
        authorAvatarUrl: r.author_avatar_url ?? null,
        authorIsVerified: r.author_is_verified === 1,
        content: r.content,
        createdAt: r.created_at,
        postAuthorUsername: r.post_author_username ?? null,
        postAuthorDisplayName: r.post_author_display_name ?? null,
        postContentSnippet: r.post_content ? r.post_content.slice(0, 140) : null,
      })),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  const handleConnections = async (
    c: Context<AppBindings>,
    mode: "followers" | "following",
  ) => {
    const username = c.req.param("username") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "25", 10) || 25, 1), 50);
    const cursor = decodeCursor(c.req.query("cursor"));

    const user = await c.env.DB.prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<{ id: string }>();
    if (user === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const joinCol = mode === "followers" ? "f.follower_id" : "f.following_id";
    const whereCol = mode === "followers" ? "f.following_id" : "f.follower_id";

    let sql = `SELECT u.*, f.created_at AS follow_created_at FROM follows f INNER JOIN users u ON u.id = ${joinCol} WHERE ${whereCol} = ?`;
    const binds: unknown[] = [user.id];
    if (cursor !== null) {
      sql += " AND (f.created_at < ? OR (f.created_at = ? AND u.id < ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY f.created_at DESC, u.id DESC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql)
      .bind(...binds)
      .all<UserRow & { follow_created_at: string }>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const followingSet = await loadFollowingSet(
      c.env.DB,
      viewerId,
      page.map((u) => u.id),
    );
    const last = page[page.length - 1];

    return c.json({
      users: page.map((u) => toPublicUser(u, viewerId !== null ? followingSet.has(u.id) : undefined)),
      nextCursor: hasMore && last ? encodeCursor(last.follow_created_at, last.id) : null,
    });
  };

  app.get("/:username/followers", optionalAuth, (c) => handleConnections(c, "followers"));
  app.get("/:username/following", optionalAuth, (c) => handleConnections(c, "following"));

  app.post("/:username/follow", requireAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const authUser = c.get("authUser")!;
    const target = await c.env.DB.prepare("SELECT * FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }
    if (target.id === authUser.id) {
      return c.json({ error: "You cannot follow yourself." }, 400);
    }

    const res = await c.env.DB.prepare(
      "INSERT OR IGNORE INTO follows (follower_id, following_id, created_at) VALUES (?, ?, ?)",
    )
      .bind(authUser.id, target.id, new Date().toISOString())
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await Promise.all([
        c.env.DB.prepare("UPDATE users SET following_count = following_count + 1 WHERE id = ?")
          .bind(authUser.id)
          .run(),
        c.env.DB.prepare("UPDATE users SET followers_count = followers_count + 1 WHERE id = ?")
          .bind(target.id)
          .run(),
        createNotification(c.env.DB, {
          recipientId: target.id,
          actorId: authUser.id,
          type: "follow",
        }),
      ]);
    }
    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(target.id)
      .first<UserRow>();
    return c.json({ following: true, user: toPublicUser(updated ?? target, true) });
  });

  app.delete("/:username/follow", requireAuth, async (c) => {
    const username = c.req.param("username") ?? "";
    const authUser = c.get("authUser")!;
    const target = await c.env.DB.prepare("SELECT * FROM users WHERE username_lower = ?")
      .bind(username.toLowerCase())
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const res = await c.env.DB.prepare(
      "DELETE FROM follows WHERE follower_id = ? AND following_id = ?",
    )
      .bind(authUser.id, target.id)
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await Promise.all([
        c.env.DB.prepare(
          "UPDATE users SET following_count = MAX(0, following_count - 1) WHERE id = ?",
        )
          .bind(authUser.id)
          .run(),
        c.env.DB.prepare(
          "UPDATE users SET followers_count = MAX(0, followers_count - 1) WHERE id = ?",
        )
          .bind(target.id)
          .run(),
      ]);
    }
    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(target.id)
      .first<UserRow>();
    return c.json({ following: false, user: toPublicUser(updated ?? target, false) });
  });

  return app;
}
