/**
 * User safety query helpers for blocking and muting across feeds, search,
 * replies, notifications, and profile interactions.
 */

export interface ViewerSafetySets {
  /** Users the viewer has blocked. */
  blockedByMe: Set<string>;
  /** Users who have blocked the viewer. */
  blockedMe: Set<string>;
  /** Users the viewer has muted. */
  mutedByMe: Set<string>;
  /** Union of all author IDs that should be hidden in feeds, comments, and notifications. */
  hiddenInFeeds: Set<string>;
  /** Union of mutually blocked user IDs (no interactions permitted). */
  blockedEitherWay: Set<string>;
}

const EMPTY_SAFETY: ViewerSafetySets = {
  blockedByMe: new Set(),
  blockedMe: new Set(),
  mutedByMe: new Set(),
  hiddenInFeeds: new Set(),
  blockedEitherWay: new Set(),
};

/** Loads blocked and muted relationship sets for the signed-in viewer. */
export async function loadViewerSafety(
  db: D1Database,
  viewerId: string | null,
): Promise<ViewerSafetySets> {
  if (viewerId === null) {
    return EMPTY_SAFETY;
  }

  const [blocksOut, blocksIn, mutesOut] = await Promise.all([
    db
      .prepare("SELECT blocked_id FROM user_blocks WHERE blocker_id = ?")
      .bind(viewerId)
      .all<{ blocked_id: string }>(),
    db
      .prepare("SELECT blocker_id FROM user_blocks WHERE blocked_id = ?")
      .bind(viewerId)
      .all<{ blocker_id: string }>(),
    db
      .prepare("SELECT muted_id FROM user_mutes WHERE muter_id = ?")
      .bind(viewerId)
      .all<{ muted_id: string }>(),
  ]);

  const blockedByMe = new Set<string>();
  const blockedMe = new Set<string>();
  const mutedByMe = new Set<string>();
  const hiddenInFeeds = new Set<string>();
  const blockedEitherWay = new Set<string>();

  for (const r of blocksOut.results) {
    blockedByMe.add(r.blocked_id);
    blockedEitherWay.add(r.blocked_id);
    hiddenInFeeds.add(r.blocked_id);
  }
  for (const r of blocksIn.results) {
    blockedMe.add(r.blocker_id);
    blockedEitherWay.add(r.blocker_id);
    hiddenInFeeds.add(r.blocker_id);
  }
  for (const r of mutesOut.results) {
    mutedByMe.add(r.muted_id);
    hiddenInFeeds.add(r.muted_id);
  }

  return { blockedByMe, blockedMe, mutedByMe, hiddenInFeeds, blockedEitherWay };
}

/** Returns true if either user has blocked the other. */
export async function isBlockedBetween(
  db: D1Database,
  userA: string,
  userB: string,
): Promise<boolean> {
  if (userA === userB) {
    return false;
  }
  const row = await db
    .prepare(
      `SELECT 1 AS ok FROM user_blocks
       WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
       LIMIT 1`,
    )
    .bind(userA, userB, userB, userA)
    .first();
  return row !== null;
}
