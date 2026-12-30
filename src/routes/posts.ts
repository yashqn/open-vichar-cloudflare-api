import { Hono, type Context } from "hono";
import {
  createNotification,
  decodeCursor,
  encodeCursor,
  loadCommentEngagement,
  loadPostEngagement,
  loadQuotedPostsMap,
  notifyMentionedUsers,
  POST_JOIN_SELECT,
  toPublicComment,
  toPublicPost,
  type CommentJoinedRow,
  type PostJoinedRow,
} from "../db/queries.js";
import { isBlockedBetween, loadViewerSafety } from "../db/safety.js";
import {
  optionalAuth,
  recordAuditLog,
  requireAuth,
  resolveUserAuthorization,
} from "../security/auth-middleware.js";
import { enforceWriteQuota } from "../security/write-limits.js";
import { generateId } from "../security/crypto.js";
import { awardXpAndSyncBadges } from "../security/gamification.js";
import { hasPermission } from "../security/permissions.js";
import {
  createCommentBodySchema,
  createPostBodySchema,
  extractHashtags,
  MAX_COMMENT_DEPTH,
} from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Loads a single hydrated post with author fields, quoted target, and viewer engagement flags. */
async function loadHydratedPost(db: D1Database, postId: string, viewerId: string | null) {
  const row = await db
    .prepare(`${POST_JOIN_SELECT} WHERE p.id = ?`)
    .bind(postId)
    .first<PostJoinedRow>();
  if (row === null) {
    return null;
  }
  const [eng, quotedMap] = await Promise.all([
    loadPostEngagement(db, [row.id], viewerId),
    loadQuotedPostsMap(db, [row]),
  ]);
  return toPublicPost(row, {
    isLiked: eng.likedIds.has(row.id),
    isShared: eng.sharedIds.has(row.id),
    isBookmarked: eng.bookmarkedIds.has(row.id),
    quotedPost: quotedMap.get(row.id) ?? null,
  });
}

/** Registers post CRUD, likes, reposts/shares, bookmarks, pinning, and nested replies routes. */
export function createPostRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.post("/", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = createPostBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const quotedPostId = parsed.data.quotedPostId ?? null;
    const quotedCommentId = parsed.data.quotedCommentId ?? null;
    const isQuoteRepost = quotedPostId !== null || quotedCommentId !== null;
    const limitRes = await enforceWriteQuota(c, isQuoteRepost ? "repost" : "post");
    if (limitRes !== null) {
      return limitRes;
    }

    const postId = generateId();
    const nowIso = new Date().toISOString();

    let quotedAuthorId: string | null = null;
    let quotedTargetSnippet: string | null = null;

    if (quotedPostId !== null) {
      const targetPost = await c.env.DB.prepare("SELECT id, author_id, content FROM posts WHERE id = ?")
        .bind(quotedPostId)
        .first<{ id: string; author_id: string; content: string }>();
      if (targetPost === null) {
        return c.json({ error: "Quoted post not found." }, 404);
      }
      quotedAuthorId = targetPost.author_id;
      quotedTargetSnippet = targetPost.content;
    } else if (quotedCommentId !== null) {
      const targetComment = await c.env.DB.prepare(
        "SELECT id, author_id, content FROM comments WHERE id = ?",
      )
        .bind(quotedCommentId)
        .first<{ id: string; author_id: string; content: string }>();
      if (targetComment === null) {
        return c.json({ error: "Quoted reply not found." }, 404);
      }
      quotedAuthorId = targetComment.author_id;
      quotedTargetSnippet = targetComment.content;
    }

    if (quotedAuthorId !== null && (await isBlockedBetween(c.env.DB, authUser.id, quotedAuthorId))) {
      return c.json({ error: "You cannot quote content from this account." }, 403);
    }

    await c.env.DB.prepare(
      `INSERT INTO posts (id, author_id, content, likes_count, comments_count, shares_count, quoted_post_id, quoted_comment_id, created_at)
       VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?)`,
    )
      .bind(postId, authUser.id, parsed.data.content, quotedPostId, quotedCommentId, nowIso)
      .run();
    await c.env.DB.prepare("UPDATE users SET posts_count = posts_count + 1 WHERE id = ?")
      .bind(authUser.id)
      .run();

    // Index #hashtags for instant Explore topic discovery.
    const tags = extractHashtags(parsed.data.content);
    if (tags.length > 0) {
      await Promise.all(
        tags.map((tag) =>
          c.env.DB.prepare(
            "INSERT OR IGNORE INTO post_hashtags (post_id, tag_lower, created_at) VALUES (?, ?, ?)",
          )
            .bind(postId, tag, nowIso)
            .run(),
        ),
      );
    }

    // Increment repost/quote counter on the quoted target and notify its author.
    const notifiedIds: string[] = [];
    if (quotedPostId !== null) {
      await c.env.DB.prepare("UPDATE posts SET shares_count = shares_count + 1 WHERE id = ?")
        .bind(quotedPostId)
        .run();
    } else if (quotedCommentId !== null) {
      await c.env.DB.prepare("UPDATE comments SET shares_count = shares_count + 1 WHERE id = ?")
        .bind(quotedCommentId)
        .run();
    }
    if (quotedAuthorId !== null) {
      await createNotification(c.env.DB, {
        recipientId: quotedAuthorId,
        actorId: authUser.id,
        type: "repost",
        postId,
        postSnippet: parsed.data.content,
        commentSnippet: quotedTargetSnippet,
      });
      notifiedIds.push(quotedAuthorId);
    }

    await notifyMentionedUsers(c.env.DB, {
      content: parsed.data.content,
      actorId: authUser.id,
      postId,
      postSnippet: parsed.data.content,
      excludeIds: notifiedIds,
    });

    // Award XP + update streak + unlock eligible badges (non-fatal).
    await awardXpAndSyncBadges(c.env.DB, authUser.id, isQuoteRepost ? 15 : 20, {
      touchStreak: true,
    }).catch(() => undefined);
    if (quotedAuthorId !== null && quotedAuthorId !== authUser.id) {
      await awardXpAndSyncBadges(c.env.DB, quotedAuthorId, 8).catch(() => undefined);
    }

    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ post }, 201);
  });

  app.get("/:id", optionalAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const post = await loadHydratedPost(c.env.DB, postId, viewerId);
    if (post === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    return c.json({ post });
  });

  app.delete("/:id", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const existing = await c.env.DB.prepare(
      "SELECT id, author_id, content, image_url FROM posts WHERE id = ?",
    )
      .bind(postId)
      .first<{ id: string; author_id: string; content: string; image_url: string | null }>();
    if (existing === null) {
      return c.json({ error: "Post not found." }, 404);
    }

    const isAuthor = existing.author_id === authUser.id;
    if (!isAuthor) {
      const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
      if (authz === null || !hasPermission(authz.permissions, "posts:delete_any")) {
        return c.json({ error: "You can only delete your own posts." }, 403);
      }
      await recordAuditLog(c.env.DB, {
        actorId: authUser.id,
        actorUsername: authUser.username,
        action: "post.delete",
        targetType: "post",
        targetId: postId,
        summary: `@${authUser.username} moderated post ${postId}: "${existing.content.slice(0, 60)}"`,
      });
    }

    await c.env.DB.prepare("DELETE FROM posts WHERE id = ?").bind(postId).run();
    if (existing.image_url) {
      const m = /^\/api\/media\/([a-fA-F0-9]{24})$/.exec(existing.image_url);
      if (m?.[1]) {
        if (c.env.MEDIA_BUCKET !== undefined) {
          await c.env.MEDIA_BUCKET.delete(`media/${m[1]}`).catch(() => undefined);
        }
        await c.env.DB.prepare("DELETE FROM media WHERE id = ?").bind(m[1]).run();
      }
    }
    await c.env.DB.prepare(
      "UPDATE users SET posts_count = MAX(0, posts_count - 1), pinned_post_id = CASE WHEN pinned_post_id = ? THEN NULL ELSE pinned_post_id END WHERE id = ?",
    )
      .bind(postId, existing.author_id)
      .run();

    return c.json({ ok: true });
  });

  // Like / Unlike post
  app.post("/:id/like", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const postRow = await c.env.DB.prepare("SELECT id, author_id, content FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ id: string; author_id: string; content: string }>();
    if (postRow === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    if (await isBlockedBetween(c.env.DB, authUser.id, postRow.author_id)) {
      return c.json({ error: "You cannot interact with this account." }, 403);
    }

    const alreadyLiked = await c.env.DB.prepare(
      "SELECT 1 FROM likes WHERE post_id = ? AND user_id = ?",
    )
      .bind(postId, authUser.id)
      .first();
    if (alreadyLiked === null) {
      const limitRes = await enforceWriteQuota(c, "like");
      if (limitRes !== null) {
        return limitRes;
      }
      const res = await c.env.DB.prepare(
        "INSERT OR IGNORE INTO likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(postId, authUser.id, new Date().toISOString())
        .run();
      if ((res.meta.changes ?? 0) > 0) {
        await c.env.DB.prepare("UPDATE posts SET likes_count = likes_count + 1 WHERE id = ?")
          .bind(postId)
          .run();
        await createNotification(c.env.DB, {
          recipientId: postRow.author_id,
          actorId: authUser.id,
          type: "like",
          postId,
          postSnippet: postRow.content,
        });
        await awardXpAndSyncBadges(c.env.DB, authUser.id, 0, { touchStreak: true }).catch(
          () => undefined,
        );
        if (postRow.author_id !== authUser.id) {
          await awardXpAndSyncBadges(c.env.DB, postRow.author_id, 5).catch(() => undefined);
        }
      }
    }

    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ post });
  });

  app.delete("/:id/like", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const res = await c.env.DB.prepare("DELETE FROM likes WHERE post_id = ? AND user_id = ?")
      .bind(postId, authUser.id)
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await c.env.DB.prepare("UPDATE posts SET likes_count = MAX(0, likes_count - 1) WHERE id = ?")
        .bind(postId)
        .run();
    }
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    if (post === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    return c.json({ post });
  });

  // Repost / Share aliases (both /repost and /share operate on the `shares` table)
  const handleRepost = async (c: Context<AppBindings>) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const postRow = await c.env.DB.prepare("SELECT id, author_id, content FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ id: string; author_id: string; content: string }>();
    if (postRow === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    if (await isBlockedBetween(c.env.DB, authUser.id, postRow.author_id)) {
      return c.json({ error: "You cannot interact with this account." }, 403);
    }
    const alreadyReposted = await c.env.DB.prepare(
      "SELECT 1 FROM shares WHERE post_id = ? AND user_id = ?",
    )
      .bind(postId, authUser.id)
      .first();
    if (alreadyReposted === null) {
      const limitRes = await enforceWriteQuota(c, "repost");
      if (limitRes !== null) {
        return limitRes;
      }
      const res = await c.env.DB.prepare(
        "INSERT OR IGNORE INTO shares (post_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(postId, authUser.id, new Date().toISOString())
        .run();
      if ((res.meta.changes ?? 0) > 0) {
        await c.env.DB.prepare("UPDATE posts SET shares_count = shares_count + 1 WHERE id = ?")
          .bind(postId)
          .run();
        await createNotification(c.env.DB, {
          recipientId: postRow.author_id,
          actorId: authUser.id,
          type: "repost",
          postId,
          postSnippet: postRow.content,
        });
        await awardXpAndSyncBadges(c.env.DB, authUser.id, 0, { touchStreak: true }).catch(
          () => undefined,
        );
        if (postRow.author_id !== authUser.id) {
          await awardXpAndSyncBadges(c.env.DB, postRow.author_id, 8).catch(() => undefined);
        }
      }
    }
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ post });
  };

  const handleUnrepost = async (c: Context<AppBindings>) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const res = await c.env.DB.prepare("DELETE FROM shares WHERE post_id = ? AND user_id = ?")
      .bind(postId, authUser.id)
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await c.env.DB.prepare("UPDATE posts SET shares_count = MAX(0, shares_count - 1) WHERE id = ?")
        .bind(postId)
        .run();
    }
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    if (post === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    return c.json({ post });
  };

  app.post("/:id/repost", requireAuth, handleRepost);
  app.delete("/:id/repost", requireAuth, handleUnrepost);
  app.post("/:id/share", requireAuth, handleRepost);
  app.delete("/:id/share", requireAuth, handleUnrepost);

  // Bookmark / Unbookmark
  app.post("/:id/bookmark", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const exists = await c.env.DB.prepare("SELECT id FROM posts WHERE id = ?").bind(postId).first();
    if (exists === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    const alreadyBookmarked = await c.env.DB.prepare(
      "SELECT 1 FROM bookmarks WHERE post_id = ? AND user_id = ?",
    )
      .bind(postId, authUser.id)
      .first();
    if (alreadyBookmarked === null) {
      const limitRes = await enforceWriteQuota(c, "bookmark");
      if (limitRes !== null) {
        return limitRes;
      }
      await c.env.DB.prepare(
        "INSERT OR IGNORE INTO bookmarks (post_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(postId, authUser.id, new Date().toISOString())
        .run();
      await awardXpAndSyncBadges(c.env.DB, authUser.id, 0, { touchStreak: true }).catch(
        () => undefined,
      );
    }
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ post });
  });

  app.delete("/:id/bookmark", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    await c.env.DB.prepare("DELETE FROM bookmarks WHERE post_id = ? AND user_id = ?")
      .bind(postId, authUser.id)
      .run();
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    if (post === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    return c.json({ post });
  });

  // Pin / Unpin post on author's profile
  app.post("/:id/pin", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const postRow = await c.env.DB.prepare("SELECT id, author_id FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ id: string; author_id: string }>();
    if (postRow === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    if (postRow.author_id !== authUser.id) {
      return c.json({ error: "You can only pin your own posts." }, 403);
    }
    await c.env.DB.prepare("UPDATE users SET pinned_post_id = ?, updated_at = ? WHERE id = ?")
      .bind(postId, new Date().toISOString(), authUser.id)
      .run();
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ pinned: true, post: post ? { ...post, isPinned: true } : null });
  });

  app.delete("/:id/pin", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    await c.env.DB.prepare(
      "UPDATE users SET pinned_post_id = NULL, updated_at = ? WHERE id = ? AND pinned_post_id = ?",
    )
      .bind(new Date().toISOString(), authUser.id, postId)
      .run();
    const post = await loadHydratedPost(c.env.DB, postId, authUser.id);
    return c.json({ pinned: false, post: post ? { ...post, isPinned: false } : null });
  });

  // Nested comments / replies
  app.get("/:id/comments", optionalAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const viewerId = c.get("authUser")?.id ?? null;
    const safety = await loadViewerSafety(c.env.DB, viewerId);
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "100", 10) || 100, 1), 200);
    const cursor = decodeCursor(c.req.query("cursor"));

    let sql = `
      SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
             cm.author_id, u.username AS author_username, u.display_name AS author_display_name,
             u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
             cm.content, cm.likes_count, cm.shares_count, cm.created_at
      FROM comments cm
      INNER JOIN users u ON u.id = cm.author_id
      WHERE cm.post_id = ?`;
    const binds: unknown[] = [postId];
    if (safety.hiddenInFeeds.size > 0) {
      const hidden = Array.from(safety.hiddenInFeeds);
      sql += ` AND cm.author_id NOT IN (${hidden.map(() => "?").join(", ")})`;
      binds.push(...hidden);
    }
    if (cursor !== null) {
      sql += " AND (cm.created_at > ? OR (cm.created_at = ? AND cm.id > ?))";
      binds.push(cursor.createdAt, cursor.createdAt, cursor.id);
    }
    sql += " ORDER BY cm.created_at ASC, cm.id ASC LIMIT ?";
    binds.push(limit + 1);

    const rowsRes = await c.env.DB.prepare(sql).bind(...binds).all<CommentJoinedRow>();
    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;

    const eng = await loadCommentEngagement(
      c.env.DB,
      page.map((r) => r.id),
      viewerId,
    );

    const last = page[page.length - 1];
    return c.json({
      comments: page.map((r) =>
        toPublicComment(r, {
          isLiked: eng.likedIds.has(r.id),
          isReposted: eng.repostedIds.has(r.id),
          isBookmarked: eng.bookmarkedIds.has(r.id),
        }),
      ),
      nextCursor: hasMore && last ? encodeCursor(last.created_at, last.id) : null,
    });
  });

  app.post("/:id/comments", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const authUser = c.get("authUser")!;
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = createCommentBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const postRow = await c.env.DB.prepare("SELECT id, author_id, content FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ id: string; author_id: string; content: string }>();
    if (postRow === null) {
      return c.json({ error: "Post not found." }, 404);
    }
    if (await isBlockedBetween(c.env.DB, authUser.id, postRow.author_id)) {
      return c.json({ error: "You cannot reply to this account." }, 403);
    }

    const limitRes = await enforceWriteQuota(c, "comment");
    if (limitRes !== null) {
      return limitRes;
    }

    let parentCommentId: string | null = null;
    let parentAuthorId: string | null = null;
    let parentAuthorUsername: string | null = null;
    let depth = 0;

    if (parsed.data.parentCommentId) {
      const parent = await c.env.DB.prepare(
        `SELECT cm.id, cm.author_id, u.username AS author_username, cm.depth
         FROM comments cm INNER JOIN users u ON u.id = cm.author_id
         WHERE cm.id = ? AND cm.post_id = ?`,
      )
        .bind(parsed.data.parentCommentId, postId)
        .first<{ id: string; author_id: string; author_username: string; depth: number }>();
      if (parent === null) {
        return c.json({ error: "Parent reply not found." }, 404);
      }
      parentCommentId = parent.id;
      parentAuthorId = parent.author_id;
      parentAuthorUsername = parent.author_username;
      depth = Math.min(parent.depth + 1, MAX_COMMENT_DEPTH);
    }

    const commentId = generateId();
    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      `INSERT INTO comments (id, post_id, parent_comment_id, parent_author_username, depth, author_id, content, likes_count, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
    )
      .bind(
        commentId,
        postId,
        parentCommentId,
        parentAuthorUsername,
        depth,
        authUser.id,
        parsed.data.content,
        nowIso,
      )
      .run();

    await c.env.DB.prepare("UPDATE posts SET comments_count = comments_count + 1 WHERE id = ?")
      .bind(postId)
      .run();

    const notifiedIds: string[] = [];
    if (parentAuthorId !== null) {
      await createNotification(c.env.DB, {
        recipientId: parentAuthorId,
        actorId: authUser.id,
        type: "reply",
        postId,
        commentId,
        postSnippet: postRow.content,
        commentSnippet: parsed.data.content,
      });
      notifiedIds.push(parentAuthorId);
    }
    if (postRow.author_id !== parentAuthorId) {
      await createNotification(c.env.DB, {
        recipientId: postRow.author_id,
        actorId: authUser.id,
        type: "comment",
        postId,
        commentId,
        postSnippet: postRow.content,
        commentSnippet: parsed.data.content,
      });
      notifiedIds.push(postRow.author_id);
    }

    await notifyMentionedUsers(c.env.DB, {
      content: parsed.data.content,
      actorId: authUser.id,
      postId,
      commentId,
      postSnippet: postRow.content,
      commentSnippet: parsed.data.content,
      excludeIds: notifiedIds,
    });

    await awardXpAndSyncBadges(c.env.DB, authUser.id, 10, { touchStreak: true }).catch(
      () => undefined,
    );

    const createdRow = await c.env.DB.prepare(
      `SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
              cm.author_id, u.username AS author_username, u.display_name AS author_display_name,
              u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
              cm.content, cm.likes_count, cm.shares_count, cm.created_at
       FROM comments cm INNER JOIN users u ON u.id = cm.author_id WHERE cm.id = ?`,
    )
      .bind(commentId)
      .first<CommentJoinedRow>();
    const postCount = await c.env.DB.prepare("SELECT comments_count FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ comments_count: number }>();

    return c.json(
      {
        comment: toPublicComment(createdRow as CommentJoinedRow, false),
        commentsCount: postCount?.comments_count ?? 1,
      },
      201,
    );
  });

  app.delete("/:id/comments/:commentId", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId");
    const authUser = c.get("authUser")!;

    const existing = await c.env.DB.prepare(
      "SELECT id, author_id, content FROM comments WHERE id = ? AND post_id = ?",
    )
      .bind(commentId, postId)
      .first<{ id: string; author_id: string; content: string }>();
    if (existing === null) {
      return c.json({ error: "Reply not found." }, 404);
    }

    if (existing.author_id !== authUser.id) {
      const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
      if (authz === null || !hasPermission(authz.permissions, "comments:delete_any")) {
        return c.json({ error: "You can only delete your own replies." }, 403);
      }
      await recordAuditLog(c.env.DB, {
        actorId: authUser.id,
        actorUsername: authUser.username,
        action: "comment.delete",
        targetType: "comment",
        targetId: commentId,
        summary: `@${authUser.username} moderated reply ${commentId}`,
      });
    }

    // Collect the entire nested descendant subtree so orphaned child replies are removed together.
    const allPostComments = await c.env.DB.prepare(
      "SELECT id, parent_comment_id FROM comments WHERE post_id = ?",
    )
      .bind(postId)
      .all<{ id: string; parent_comment_id: string | null }>();

    const toDelete = new Set<string>([commentId]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const row of allPostComments.results) {
        if (row.parent_comment_id && toDelete.has(row.parent_comment_id) && !toDelete.has(row.id)) {
          toDelete.add(row.id);
          grew = true;
        }
      }
    }

    const deletedIds = Array.from(toDelete);
    const ph = deletedIds.map(() => "?").join(", ");
    await c.env.DB.prepare(`DELETE FROM comments WHERE id IN (${ph})`).bind(...deletedIds).run();
    await c.env.DB.prepare("UPDATE posts SET comments_count = MAX(0, comments_count - ?) WHERE id = ?")
      .bind(deletedIds.length, postId)
      .run();

    const postCount = await c.env.DB.prepare("SELECT comments_count FROM posts WHERE id = ?")
      .bind(postId)
      .first<{ comments_count: number }>();

    return c.json({ ok: true, deletedIds, commentsCount: postCount?.comments_count ?? 0 });
  });

  const loadSingleHydratedComment = async (
    db: D1Database,
    postId: string,
    commentId: string,
    viewerId: string,
  ) => {
    const row = await db
      .prepare(
        `SELECT cm.id, cm.post_id, cm.parent_comment_id, cm.parent_author_username, cm.depth,
                cm.author_id, u.username AS author_username, u.display_name AS author_display_name,
                u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
                cm.content, cm.likes_count, cm.shares_count, cm.created_at
         FROM comments cm INNER JOIN users u ON u.id = cm.author_id WHERE cm.id = ? AND cm.post_id = ?`,
      )
      .bind(commentId, postId)
      .first<CommentJoinedRow>();
    if (row === null) {
      return null;
    }
    const eng = await loadCommentEngagement(db, [row.id], viewerId);
    return {
      row,
      comment: toPublicComment(row, {
        isLiked: eng.likedIds.has(row.id),
        isReposted: eng.repostedIds.has(row.id),
        isBookmarked: eng.bookmarkedIds.has(row.id),
      }),
    };
  };

  app.post("/:id/comments/:commentId/like", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    const exists = await c.env.DB.prepare(
      "SELECT id FROM comments WHERE id = ? AND post_id = ?",
    )
      .bind(commentId, postId)
      .first();
    if (exists === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    const alreadyLiked = await c.env.DB.prepare(
      "SELECT 1 FROM comment_likes WHERE comment_id = ? AND user_id = ?",
    )
      .bind(commentId, authUser.id)
      .first();
    if (alreadyLiked === null) {
      const limitRes = await enforceWriteQuota(c, "like");
      if (limitRes !== null) {
        return limitRes;
      }
      const res = await c.env.DB.prepare(
        "INSERT OR IGNORE INTO comment_likes (comment_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(commentId, authUser.id, new Date().toISOString())
        .run();
      if ((res.meta.changes ?? 0) > 0) {
        await c.env.DB.prepare("UPDATE comments SET likes_count = likes_count + 1 WHERE id = ?")
          .bind(commentId)
          .run();
      }
    }
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({ liked: true, likesCount: hydrated.row.likes_count, comment: hydrated.comment });
  });

  app.delete("/:id/comments/:commentId/like", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    const res = await c.env.DB.prepare("DELETE FROM comment_likes WHERE comment_id = ? AND user_id = ?")
      .bind(commentId, authUser.id)
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await c.env.DB.prepare(
        "UPDATE comments SET likes_count = MAX(0, likes_count - 1) WHERE id = ?",
      )
        .bind(commentId)
        .run();
    }
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({ liked: false, likesCount: hydrated.row.likes_count, comment: hydrated.comment });
  });

  // Reply Repost / Unrepost
  const handleCommentRepost = async (c: Context<AppBindings>) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    const target = await c.env.DB.prepare(
      "SELECT id, author_id, content FROM comments WHERE id = ? AND post_id = ?",
    )
      .bind(commentId, postId)
      .first<{ id: string; author_id: string; content: string }>();
    if (target === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    const alreadyReposted = await c.env.DB.prepare(
      "SELECT 1 FROM comment_reposts WHERE comment_id = ? AND user_id = ?",
    )
      .bind(commentId, authUser.id)
      .first();
    if (alreadyReposted === null) {
      const limitRes = await enforceWriteQuota(c, "repost");
      if (limitRes !== null) {
        return limitRes;
      }
      const res = await c.env.DB.prepare(
        "INSERT OR IGNORE INTO comment_reposts (comment_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(commentId, authUser.id, new Date().toISOString())
        .run();
      if ((res.meta.changes ?? 0) > 0) {
        await c.env.DB.prepare("UPDATE comments SET shares_count = shares_count + 1 WHERE id = ?")
          .bind(commentId)
          .run();
        await createNotification(c.env.DB, {
          recipientId: target.author_id,
          actorId: authUser.id,
          type: "repost",
          postId,
          commentId,
          commentSnippet: target.content,
        });
      }
    }
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({
      reposted: true,
      repostsCount: hydrated.row.shares_count,
      sharesCount: hydrated.row.shares_count,
      comment: hydrated.comment,
    });
  };

  const handleCommentUnrepost = async (c: Context<AppBindings>) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    const res = await c.env.DB.prepare(
      "DELETE FROM comment_reposts WHERE comment_id = ? AND user_id = ?",
    )
      .bind(commentId, authUser.id)
      .run();
    if ((res.meta.changes ?? 0) > 0) {
      await c.env.DB.prepare(
        "UPDATE comments SET shares_count = MAX(0, shares_count - 1) WHERE id = ?",
      )
        .bind(commentId)
        .run();
    }
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({
      reposted: false,
      repostsCount: hydrated.row.shares_count,
      sharesCount: hydrated.row.shares_count,
      comment: hydrated.comment,
    });
  };

  app.post("/:id/comments/:commentId/repost", requireAuth, handleCommentRepost);
  app.delete("/:id/comments/:commentId/repost", requireAuth, handleCommentUnrepost);
  app.post("/:id/comments/:commentId/share", requireAuth, handleCommentRepost);
  app.delete("/:id/comments/:commentId/share", requireAuth, handleCommentUnrepost);

  // Reply Save (Bookmark) / Unsave
  app.post("/:id/comments/:commentId/bookmark", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    const exists = await c.env.DB.prepare("SELECT id FROM comments WHERE id = ? AND post_id = ?")
      .bind(commentId, postId)
      .first();
    if (exists === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    const alreadyBookmarked = await c.env.DB.prepare(
      "SELECT 1 FROM comment_bookmarks WHERE comment_id = ? AND user_id = ?",
    )
      .bind(commentId, authUser.id)
      .first();
    if (alreadyBookmarked === null) {
      const limitRes = await enforceWriteQuota(c, "bookmark");
      if (limitRes !== null) {
        return limitRes;
      }
      await c.env.DB.prepare(
        "INSERT OR IGNORE INTO comment_bookmarks (comment_id, user_id, created_at) VALUES (?, ?, ?)",
      )
        .bind(commentId, authUser.id, new Date().toISOString())
        .run();
    }
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({ bookmarked: true, comment: hydrated.comment });
  });

  app.delete("/:id/comments/:commentId/bookmark", requireAuth, async (c) => {
    const postId = c.req.param("id") ?? "";
    const commentId = c.req.param("commentId") ?? "";
    const authUser = c.get("authUser")!;
    await c.env.DB.prepare("DELETE FROM comment_bookmarks WHERE comment_id = ? AND user_id = ?")
      .bind(commentId, authUser.id)
      .run();
    const hydrated = await loadSingleHydratedComment(c.env.DB, postId, commentId, authUser.id);
    if (hydrated === null) {
      return c.json({ error: "Reply not found." }, 404);
    }
    return c.json({ bookmarked: false, comment: hydrated.comment });
  });

  return app;
}
