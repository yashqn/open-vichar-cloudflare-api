import type { Permission } from "../security/permissions.js";
import { resolveLevelFromXp } from "../security/gamification.js";
import { extractMentionedUsernames } from "../security/sanitize.js";
import { base64UrlEncode, generateId } from "../security/crypto.js";
import type { RoleSummary } from "../types.js";

/** Raw SQL row shape for `users` queries. */
export interface UserRow {
  id: string;
  username: string;
  username_lower: string;
  display_name: string;
  bio: string;
  dob: string | null;
  location: string | null;
  website: string | null;
  country: string | null;
  email: string | null;
  email_lower: string | null;
  email_verified: number;
  username_changes_count: number;
  last_username_changed_at: string | null;
  pinned_post_id: string | null;
  notifications_seen_at: string | null;
  avatar_url: string | null;
  cover_url: string | null;
  password_hash: string;
  is_verified: number;
  verified_at: string | null;
  suspended: number;
  suspended_reason: string | null;
  followers_count: number;
  following_count: number;
  posts_count: number;
  xp?: number;
  streak_days?: number;
  longest_streak_days?: number;
  invited_by_user_id?: string | null;
  invite_code_used?: string | null;
  created_at: string;
  updated_at: string;
}

/** Joined SQL row shape for posts + author columns. */
export interface PostJoinedRow {
  id: string;
  author_id: string;
  author_username: string;
  author_display_name: string;
  author_avatar_url: string | null;
  author_is_verified: number;
  content: string;
  image_url?: string | null;
  likes_count: number;
  comments_count: number;
  shares_count: number;
  quoted_post_id?: string | null;
  quoted_comment_id?: string | null;
  created_at: string;
}

/** Embedded quoted post or reply card returned inside a quoting post. */
export interface PublicQuotedPost {
  id: string;
  kind: "post" | "reply";
  postId: string;
  authorId: string;
  authorUsername: string;
  authorDisplayName: string;
  authorAvatarUrl: string | null;
  authorIsVerified: boolean;
  content: string;
  createdAt: string;
}

/** Joined SQL row shape for comments + author columns. */
export interface CommentJoinedRow {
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
  likes_count: number;
  shares_count: number;
  created_at: string;
}

/** Encodes a `(createdAt, id)` tuple into an opaque base64url pagination cursor. */
export function encodeCursor(createdAt: string, id: string): string {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify({ c: createdAt, i: id })));
}

/** Decodes an opaque pagination cursor, returning `null` if invalid. */
export function decodeCursor(raw: string | undefined): { createdAt: string; id: string } | null {
  if (!raw) {
    return null;
  }
  try {
    const padded = raw.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (raw.length % 4)) % 4);
    const parsed = JSON.parse(atob(padded)) as { c?: unknown; i?: unknown };
    if (typeof parsed.c === "string" && typeof parsed.i === "string") {
      return { createdAt: parsed.c, id: parsed.i };
    }
    return null;
  } catch {
    return null;
  }
}

/** Maps a D1 `users` row to the exact `SocialUser` JSON contract expected by the frontend. */
export function toPublicUser(
  row: UserRow,
  isFollowing?: boolean,
  extras?: {
    includePrivateEmail?: boolean;
    repostsCount?: number;
    repliesCount?: number;
    likesCount?: number;
    bookmarksCount?: number;
    roles?: RoleSummary[];
    permissions?: Permission[];
    isBlocked?: boolean;
    isMuted?: boolean;
    blockedByTarget?: boolean;
    invitedByUsername?: string | null;
  },
) {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    bio: row.bio,
    dob: row.dob ?? null,
    location: row.location ?? null,
    website: row.website ?? null,
    country: row.country ?? null,
    ...(extras?.includePrivateEmail
      ? { email: row.email ?? null, emailVerified: row.email_verified === 1 }
      : {}),
    usernameChangesCount: row.username_changes_count ?? 0,
    lastUsernameChangedAt: row.last_username_changed_at ?? null,
    pinnedPostId: row.pinned_post_id ?? null,
    avatarUrl: row.avatar_url ?? null,
    coverUrl: row.cover_url ?? null,
    followersCount: row.followers_count,
    followingCount: row.following_count,
    postsCount: row.posts_count,
    ...(extras?.repostsCount !== undefined ? { repostsCount: extras.repostsCount } : {}),
    ...(extras?.repliesCount !== undefined ? { repliesCount: extras.repliesCount } : {}),
    ...(extras?.likesCount !== undefined ? { likesCount: extras.likesCount } : {}),
    ...(extras?.bookmarksCount !== undefined ? { bookmarksCount: extras.bookmarksCount } : {}),
    ...(extras?.roles !== undefined ? { roles: extras.roles } : {}),
    ...(extras?.permissions !== undefined ? { permissions: extras.permissions } : {}),
    ...(extras?.isBlocked !== undefined ? { isBlocked: extras.isBlocked } : {}),
    ...(extras?.isMuted !== undefined ? { isMuted: extras.isMuted } : {}),
    ...(extras?.blockedByTarget !== undefined ? { blockedByTarget: extras.blockedByTarget } : {}),
    ...(extras?.invitedByUsername !== undefined ? { invitedByUsername: extras.invitedByUsername } : {}),
    isVerified: row.is_verified === 1,
    verifiedAt: row.is_verified === 1 ? (row.verified_at ?? row.updated_at ?? row.created_at) : null,
    xp: row.xp ?? 0,
    level: resolveLevelFromXp(row.xp ?? 0).level,
    levelTitle: resolveLevelFromXp(row.xp ?? 0).title,
    streakDays: row.streak_days ?? 0,
    suspended: row.suspended === 1,
    suspendedReason: row.suspended_reason ?? null,
    createdAt: row.created_at,
    ...(isFollowing !== undefined ? { isFollowing } : {}),
  };
}

/** Maps a joined post row + viewer engagement booleans + optional quoted target to `SocialPost`. */
export function toPublicPost(
  row: PostJoinedRow,
  flags?: {
    isLiked?: boolean;
    isShared?: boolean;
    isBookmarked?: boolean;
    isPinned?: boolean;
    quotedPost?: PublicQuotedPost | null;
  },
) {
  const shared = flags?.isShared ?? false;
  return {
    id: row.id,
    authorId: row.author_id,
    authorUsername: row.author_username,
    authorDisplayName: row.author_display_name,
    authorAvatarUrl: row.author_avatar_url ?? null,
    authorIsVerified: row.author_is_verified === 1,
    content: row.content,
    imageUrl: row.image_url ?? null,
    likesCount: row.likes_count,
    commentsCount: row.comments_count,
    sharesCount: row.shares_count,
    repostsCount: row.shares_count,
    isLiked: flags?.isLiked ?? false,
    isShared: shared,
    isReposted: shared,
    isBookmarked: flags?.isBookmarked ?? false,
    ...(flags?.isPinned !== undefined ? { isPinned: flags.isPinned } : {}),
    ...(flags?.quotedPost !== undefined ? { quotedPost: flags.quotedPost } : {}),
    createdAt: row.created_at,
  };
}

/** Maps a joined comment row + viewer engagement flags to `SocialComment`. */
export function toPublicComment(
  row: CommentJoinedRow,
  flags?: boolean | { isLiked?: boolean; isReposted?: boolean; isBookmarked?: boolean },
) {
  const normalized =
    typeof flags === "boolean"
      ? { isLiked: flags, isReposted: false, isBookmarked: false }
      : {
          isLiked: flags?.isLiked ?? false,
          isReposted: flags?.isReposted ?? false,
          isBookmarked: flags?.isBookmarked ?? false,
        };
  const sharesCount = row.shares_count ?? 0;
  return {
    id: row.id,
    postId: row.post_id,
    parentCommentId: row.parent_comment_id ?? null,
    parentAuthorUsername: row.parent_author_username ?? null,
    depth: row.depth,
    authorId: row.author_id,
    authorUsername: row.author_username,
    authorDisplayName: row.author_display_name,
    authorAvatarUrl: row.author_avatar_url ?? null,
    authorIsVerified: row.author_is_verified === 1,
    content: row.content,
    likesCount: row.likes_count,
    sharesCount,
    repostsCount: sharesCount,
    isLiked: normalized.isLiked,
    isReposted: normalized.isReposted,
    isBookmarked: normalized.isBookmarked,
    createdAt: row.created_at,
  };
}

/** Hydrates liked/reposted/bookmarked comment ID sets for a batch of replies. */
export async function loadCommentEngagement(
  db: D1Database,
  commentIds: readonly string[],
  viewerId: string | null,
): Promise<{
  likedIds: Set<string>;
  repostedIds: Set<string>;
  bookmarkedIds: Set<string>;
}> {
  const likedIds = new Set<string>();
  const repostedIds = new Set<string>();
  const bookmarkedIds = new Set<string>();
  if (viewerId === null || commentIds.length === 0) {
    return { likedIds, repostedIds, bookmarkedIds };
  }
  const placeholders = commentIds.map(() => "?").join(", ");
  const [likesRes, repostsRes, bookmarksRes] = await Promise.all([
    db
      .prepare(`SELECT comment_id FROM comment_likes WHERE user_id = ? AND comment_id IN (${placeholders})`)
      .bind(viewerId, ...commentIds)
      .all<{ comment_id: string }>(),
    db
      .prepare(`SELECT comment_id FROM comment_reposts WHERE user_id = ? AND comment_id IN (${placeholders})`)
      .bind(viewerId, ...commentIds)
      .all<{ comment_id: string }>(),
    db
      .prepare(
        `SELECT comment_id FROM comment_bookmarks WHERE user_id = ? AND comment_id IN (${placeholders})`,
      )
      .bind(viewerId, ...commentIds)
      .all<{ comment_id: string }>(),
  ]);
  for (const r of likesRes.results) likedIds.add(r.comment_id);
  for (const r of repostsRes.results) repostedIds.add(r.comment_id);
  for (const r of bookmarksRes.results) bookmarkedIds.add(r.comment_id);
  return { likedIds, repostedIds, bookmarkedIds };
}

/** Shared SQL SELECT projection for joining posts with their live author profile fields. */
export const POST_JOIN_SELECT = `
  SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
         u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
         p.content, p.image_url, p.likes_count, p.comments_count, p.shares_count,
         p.quoted_post_id, p.quoted_comment_id, p.created_at
  FROM posts p
  INNER JOIN users u ON u.id = p.author_id
`;

/**
 * Batch-hydrates embedded quoted posts and quoted replies for a page of post rows
 * in at most 2 SQL queries (zero N+1 lookups).
 */
export async function loadQuotedPostsMap(
  db: D1Database,
  rows: readonly PostJoinedRow[],
): Promise<Map<string, PublicQuotedPost>> {
  const result = new Map<string, PublicQuotedPost>();
  const quotedPostIds = Array.from(
    new Set(rows.map((r) => r.quoted_post_id).filter((id): id is string => Boolean(id))),
  );
  const quotedCommentIds = Array.from(
    new Set(rows.map((r) => r.quoted_comment_id).filter((id): id is string => Boolean(id))),
  );

  if (quotedPostIds.length === 0 && quotedCommentIds.length === 0) {
    return result;
  }

  const postsById = new Map<string, PublicQuotedPost>();
  const commentsById = new Map<string, PublicQuotedPost>();

  const queries: Promise<void>[] = [];
  if (quotedPostIds.length > 0) {
    const ph = quotedPostIds.map(() => "?").join(", ");
    queries.push(
      db
        .prepare(
          `SELECT p.id, p.author_id, u.username AS author_username, u.display_name AS author_display_name,
                  u.avatar_url AS author_avatar_url, u.is_verified AS author_is_verified,
                  p.content, p.created_at
           FROM posts p
           INNER JOIN users u ON u.id = p.author_id
           WHERE p.id IN (${ph})`,
        )
        .bind(...quotedPostIds)
        .all<{
          id: string;
          author_id: string;
          author_username: string;
          author_display_name: string;
          author_avatar_url: string | null;
          author_is_verified: number;
          content: string;
          created_at: string;
        }>()
        .then((res) => {
          for (const q of res.results) {
            postsById.set(q.id, {
              id: q.id,
              kind: "post",
              postId: q.id,
              authorId: q.author_id,
              authorUsername: q.author_username,
              authorDisplayName: q.author_display_name,
              authorAvatarUrl: q.author_avatar_url ?? null,
              authorIsVerified: q.author_is_verified === 1,
              content: q.content,
              createdAt: q.created_at,
            });
          }
        }),
    );
  }

  if (quotedCommentIds.length > 0) {
    const ph = quotedCommentIds.map(() => "?").join(", ");
    queries.push(
      db
        .prepare(
          `SELECT cm.id, cm.post_id, cm.author_id, u.username AS author_username,
                  u.display_name AS author_display_name, u.avatar_url AS author_avatar_url,
                  u.is_verified AS author_is_verified, cm.content, cm.created_at
           FROM comments cm
           INNER JOIN users u ON u.id = cm.author_id
           WHERE cm.id IN (${ph})`,
        )
        .bind(...quotedCommentIds)
        .all<{
          id: string;
          post_id: string;
          author_id: string;
          author_username: string;
          author_display_name: string;
          author_avatar_url: string | null;
          author_is_verified: number;
          content: string;
          created_at: string;
        }>()
        .then((res) => {
          for (const q of res.results) {
            commentsById.set(q.id, {
              id: q.id,
              kind: "reply",
              postId: q.post_id,
              authorId: q.author_id,
              authorUsername: q.author_username,
              authorDisplayName: q.author_display_name,
              authorAvatarUrl: q.author_avatar_url ?? null,
              authorIsVerified: q.author_is_verified === 1,
              content: q.content,
              createdAt: q.created_at,
            });
          }
        }),
    );
  }

  await Promise.all(queries);

  for (const row of rows) {
    if (row.quoted_post_id) {
      const target = postsById.get(row.quoted_post_id);
      if (target) result.set(row.id, target);
    } else if (row.quoted_comment_id) {
      const target = commentsById.get(row.quoted_comment_id);
      if (target) result.set(row.id, target);
    }
  }
  return result;
}

/** Hydrates liked/reposted/bookmarked post ID sets for a batch of posts in 3 compact queries. */
export async function loadPostEngagement(
  db: D1Database,
  postIds: readonly string[],
  viewerId: string | null,
): Promise<{
  likedIds: Set<string>;
  sharedIds: Set<string>;
  bookmarkedIds: Set<string>;
}> {
  const likedIds = new Set<string>();
  const sharedIds = new Set<string>();
  const bookmarkedIds = new Set<string>();
  if (viewerId === null || postIds.length === 0) {
    return { likedIds, sharedIds, bookmarkedIds };
  }
  const placeholders = postIds.map(() => "?").join(", ");
  const [likesRes, sharesRes, bookmarksRes] = await Promise.all([
    db
      .prepare(`SELECT post_id FROM likes WHERE user_id = ? AND post_id IN (${placeholders})`)
      .bind(viewerId, ...postIds)
      .all<{ post_id: string }>(),
    db
      .prepare(`SELECT post_id FROM shares WHERE user_id = ? AND post_id IN (${placeholders})`)
      .bind(viewerId, ...postIds)
      .all<{ post_id: string }>(),
    db
      .prepare(`SELECT post_id FROM bookmarks WHERE user_id = ? AND post_id IN (${placeholders})`)
      .bind(viewerId, ...postIds)
      .all<{ post_id: string }>(),
  ]);
  for (const r of likesRes.results) likedIds.add(r.post_id);
  for (const r of sharesRes.results) sharedIds.add(r.post_id);
  for (const r of bookmarksRes.results) bookmarkedIds.add(r.post_id);
  return { likedIds, sharedIds, bookmarkedIds };
}

/** Creates an activity notification (silently skipped when actor === recipient). */
export async function createNotification(
  db: D1Database,
  params: {
    recipientId: string;
    actorId: string;
    type: "like" | "repost" | "comment" | "reply" | "follow" | "mention";
    postId?: string | null;
    commentId?: string | null;
    postSnippet?: string | null;
    commentSnippet?: string | null;
  },
): Promise<void> {
  if (params.recipientId === params.actorId) {
    return;
  }
  await db
    .prepare(
      `INSERT INTO notifications (id, recipient_id, actor_id, type, post_id, comment_id, post_snippet, comment_snippet, read, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
    )
    .bind(
      generateId(),
      params.recipientId,
      params.actorId,
      params.type,
      params.postId ?? null,
      params.commentId ?? null,
      params.postSnippet ? params.postSnippet.slice(0, 140) : null,
      params.commentSnippet ? params.commentSnippet.slice(0, 140) : null,
      new Date().toISOString(),
    )
    .run();
}

/** Sends `@mention` notifications for valid usernames tagged inside a post or comment. */
export async function notifyMentionedUsers(
  db: D1Database,
  params: {
    content: string;
    actorId: string;
    postId: string;
    commentId?: string | null;
    postSnippet?: string | null;
    commentSnippet?: string | null;
    excludeIds?: readonly string[];
  },
): Promise<void> {
  const handles = extractMentionedUsernames(params.content);
  if (handles.length === 0) {
    return;
  }
  const placeholders = handles.map(() => "?").join(", ");
  const rows = await db
    .prepare(`SELECT id FROM users WHERE username_lower IN (${placeholders})`)
    .bind(...handles)
    .all<{ id: string }>();

  const excluded = new Set([params.actorId, ...(params.excludeIds ?? [])]);
  await Promise.all(
    rows.results
      .filter((r) => !excluded.has(r.id))
      .map((r) =>
        createNotification(db, {
          recipientId: r.id,
          actorId: params.actorId,
          type: "mention",
          postId: params.postId,
          commentId: params.commentId ?? null,
          postSnippet: params.postSnippet ?? null,
          commentSnippet: params.commentSnippet ?? null,
        }),
      ),
  );
}
