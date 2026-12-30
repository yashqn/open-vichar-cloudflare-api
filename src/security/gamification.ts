/**
 * Vcharr Gamification Engine: XP, Levels, Daily Streaks, Task-Earned Badges & Ability Unlocks.
 *
 * Design principles:
 * - Rewards thoughtful participation (posts, replies, received likes/reposts, followers, streaks).
 * - Unverified users start without profile/cover image uploads and with conservative write quotas.
 * - Earning specific badges unlocks Profile Picture, Cover Picture, and boosted daily/hourly quotas.
 * - Blue-checkmark Verified users (`is_verified = 1`) unlock all abilities immediately.
 */

export type BadgeSlug =
  | "portrait_bearer"
  | "canvas_weaver"
  | "scribe"
  | "amplifier"
  | "conversationalist"
  | "patron"
  | "flame_keeper"
  | "resonant_voice";

export interface LevelDefinition {
  level: number;
  title: string;
  sanskritTitle: string;
  minXp: number;
}

export const LEVEL_TABLE: readonly LevelDefinition[] = [
  { level: 1, title: "Seeker", sanskritTitle: "जिज्ञासु", minXp: 0 },
  { level: 2, title: "Observer", sanskritTitle: "द्रष्टा", minXp: 100 },
  { level: 3, title: "Thinker", sanskritTitle: "विचारक", minXp: 250 },
  { level: 4, title: "Articulator", sanskritTitle: "वक्ता", minXp: 500 },
  { level: 5, title: "Curator", sanskritTitle: "संग्रहकर्ता", minXp: 900 },
  { level: 6, title: "Philosopher", sanskritTitle: "दार्शनिक", minXp: 1500 },
  { level: 7, title: "Scholar", sanskritTitle: "विद्वान", minXp: 2400 },
  { level: 8, title: "Mentor", sanskritTitle: "मार्गदर्शक", minXp: 3600 },
  { level: 9, title: "Luminary", sanskritTitle: "प्रकाशस्तंभ", minXp: 5200 },
  { level: 10, title: "Acharya", sanskritTitle: "आचार्य", minXp: 7500 },
];

export interface BadgeDefinition {
  slug: BadgeSlug;
  name: string;
  icon: string;
  category: "identity" | "creation" | "community" | "dedication";
  taskSummary: string;
  perkSummary: string;
  xpBonus: number;
  unlocksAvatar?: boolean;
  unlocksCover?: boolean;
  quotaBoosts?: Partial<{
    post: number;
    repost: number;
    comment: number;
    like: number;
    bookmark: number;
  }>;
}

export const BADGE_CATALOG: readonly BadgeDefinition[] = [
  {
    slug: "portrait_bearer",
    name: "Portrait Bearer",
    icon: "🎨",
    category: "identity",
    taskSummary: "Verify your email address OR publish 3 Vichars and reach Level 2 (100 XP)",
    perkSummary: "Unlocks Profile Picture (Avatar) upload",
    xpBonus: 50,
    unlocksAvatar: true,
  },
  {
    slug: "canvas_weaver",
    name: "Canvas Weaver",
    icon: "🖼️",
    category: "identity",
    taskSummary: "Reach Level 3 (250 XP) with at least 5 Vichars and 5 Replies",
    perkSummary: "Unlocks Cover Picture (Profile Banner) upload",
    xpBonus: 75,
    unlocksCover: true,
  },
  {
    slug: "scribe",
    name: "Scribe",
    icon: "✍️",
    category: "creation",
    taskSummary: "Publish 10 original Vichars",
    perkSummary: "+5 Posts per day",
    xpBonus: 60,
    quotaBoosts: { post: 5 },
  },
  {
    slug: "amplifier",
    name: "Amplifier",
    icon: "🔁",
    category: "community",
    taskSummary: "Share 10 Reposts or Quote Reposts and receive 10 Likes",
    perkSummary: "+10 Reposts & Quote Reposts per day",
    xpBonus: 60,
    quotaBoosts: { repost: 10 },
  },
  {
    slug: "conversationalist",
    name: "Conversationalist",
    icon: "💬",
    category: "community",
    taskSummary: "Write 15 thoughtful Replies",
    perkSummary: "+15 Comments per day",
    xpBonus: 60,
    quotaBoosts: { comment: 15 },
  },
  {
    slug: "patron",
    name: "Patron of Thought",
    icon: "❤️",
    category: "community",
    taskSummary: "Give 20 Likes and save 5 Bookmarks",
    perkSummary: "+15 Likes per hour & +15 Bookmarks per day",
    xpBonus: 50,
    quotaBoosts: { like: 15, bookmark: 15 },
  },
  {
    slug: "flame_keeper",
    name: "Flame Keeper",
    icon: "🔥",
    category: "dedication",
    taskSummary: "Maintain a 7-day active streak on Vcharr",
    perkSummary: "+5 Posts/day, +10 Likes/hour & Flame badge",
    xpBonus: 100,
    quotaBoosts: { post: 5, like: 10 },
  },
  {
    slug: "resonant_voice",
    name: "Resonant Voice",
    icon: "✨",
    category: "creation",
    taskSummary: "Reach 10 Followers OR receive 50 Likes on your Vichars",
    perkSummary: "+10 Posts/day & +15 Reposts/day",
    xpBonus: 100,
    quotaBoosts: { post: 10, repost: 15 },
  },
];

export const BASE_UNVERIFIED_QUOTAS = {
  post: 5,
  repost: 10,
  comment: 10,
  like: 10,
  bookmark: 10,
} as const;

export const VERIFIED_QUOTAS = {
  post: 50,
  repost: 100,
  comment: 100,
  like: 100,
  bookmark: 100,
} as const;

export interface LevelProgress {
  level: number;
  title: string;
  sanskritTitle: string;
  xp: number;
  currentLevelXp: number;
  nextLevelXp: number | null;
  progressPct: number;
}

export function resolveLevelFromXp(xpRaw: number): LevelProgress {
  const xp = Math.max(0, Math.floor(xpRaw));
  let current = LEVEL_TABLE[0]!;
  let next: LevelDefinition | null = null;

  for (let i = 0; i < LEVEL_TABLE.length; i += 1) {
    const tier = LEVEL_TABLE[i]!;
    if (xp >= tier.minXp) {
      current = tier;
      next = LEVEL_TABLE[i + 1] ?? null;
    } else {
      break;
    }
  }

  const progressPct =
    next === null
      ? 100
      : Math.min(
          100,
          Math.max(0, Math.round(((xp - current.minXp) / (next.minXp - current.minXp)) * 100)),
        );

  return {
    level: current.level,
    title: current.title,
    sanskritTitle: current.sanskritTitle,
    xp,
    currentLevelXp: current.minXp,
    nextLevelXp: next?.minXp ?? null,
    progressPct,
  };
}

export interface EffectiveAbilities {
  canUploadAvatar: boolean;
  canUploadCover: boolean;
  limits: {
    post: number;
    repost: number;
    comment: number;
    like: number;
    bookmark: number;
  };
}

export function computeEffectiveAbilities(
  isVerified: boolean,
  earnedSlugs: ReadonlySet<string>,
): EffectiveAbilities {
  if (isVerified) {
    return {
      canUploadAvatar: true,
      canUploadCover: true,
      limits: { ...VERIFIED_QUOTAS },
    };
  }

  let canUploadAvatar = false;
  let canUploadCover = false;
  const limits: EffectiveAbilities["limits"] = { ...BASE_UNVERIFIED_QUOTAS };

  for (const badge of BADGE_CATALOG) {
    if (!earnedSlugs.has(badge.slug)) {
      continue;
    }
    if (badge.unlocksAvatar) {
      canUploadAvatar = true;
    }
    if (badge.unlocksCover) {
      canUploadCover = true;
    }
    if (badge.quotaBoosts) {
      if (badge.quotaBoosts.post) limits.post = Math.min(VERIFIED_QUOTAS.post, limits.post + badge.quotaBoosts.post);
      if (badge.quotaBoosts.repost) limits.repost = Math.min(VERIFIED_QUOTAS.repost, limits.repost + badge.quotaBoosts.repost);
      if (badge.quotaBoosts.comment) limits.comment = Math.min(VERIFIED_QUOTAS.comment, limits.comment + badge.quotaBoosts.comment);
      if (badge.quotaBoosts.like) limits.like = Math.min(VERIFIED_QUOTAS.like, limits.like + badge.quotaBoosts.like);
      if (badge.quotaBoosts.bookmark) limits.bookmark = Math.min(VERIFIED_QUOTAS.bookmark, limits.bookmark + badge.quotaBoosts.bookmark);
    }
  }

  return { canUploadAvatar, canUploadCover, limits };
}

/** Lightweight helper for middleware/routes: loads earned badge slugs for a user from D1. */
export async function loadUserEarnedBadgeSlugs(
  db: D1Database,
  userId: string,
): Promise<Set<string>> {
  const rows = await db
    .prepare("SELECT badge_slug FROM user_badges WHERE user_id = ?")
    .bind(userId)
    .all<{ badge_slug: string }>()
    .catch(() => ({ results: [] as { badge_slug: string }[] }));
  return new Set(rows.results.map((r) => r.badge_slug));
}

/** Loads effective abilities for an authenticated user (fast 1-query lookup for unverified users). */
export async function resolveUserAbilities(
  db: D1Database,
  userId: string,
  isVerified: boolean,
): Promise<EffectiveAbilities> {
  if (isVerified) {
    return computeEffectiveAbilities(true, new Set());
  }
  const slugs = await loadUserEarnedBadgeSlugs(db, userId);
  return computeEffectiveAbilities(false, slugs);
}

interface UserMetricsSnapshot {
  xp: number;
  emailVerified: boolean;
  isVerified: boolean;
  hasBio: boolean;
  streakDays: number;
  longestStreakDays: number;
  lastActiveDay: string | null;
  lastCheckinDay: string | null;
  postsCount: number;
  originalPostsCount: number;
  repliesCount: number;
  repostsMadeCount: number;
  likesGivenCount: number;
  likesReceivedCount: number;
  bookmarksCount: number;
  followersCount: number;
}

async function loadUserMetricsSnapshot(
  db: D1Database,
  userId: string,
): Promise<UserMetricsSnapshot | null> {
  const user = await db
    .prepare(
      `SELECT xp, email_verified, is_verified, bio, streak_days, longest_streak_days,
              last_active_day, last_checkin_day, posts_count, followers_count
       FROM users WHERE id = ?`,
    )
    .bind(userId)
    .first<{
      xp: number;
      email_verified: number;
      is_verified: number;
      bio: string;
      streak_days: number;
      longest_streak_days: number;
      last_active_day: string | null;
      last_checkin_day: string | null;
      posts_count: number;
      followers_count: number;
    }>();

  if (user === null) {
    return null;
  }

  const [
    origPostsRes,
    quotePostsRes,
    repliesRes,
    sharesRes,
    likesGivenRes,
    likesReceivedRes,
    bookmarksRes,
  ] = await Promise.all([
    db
      .prepare("SELECT COUNT(*) AS cnt FROM posts WHERE author_id = ? AND quoted_post_id IS NULL AND quoted_comment_id IS NULL")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM posts WHERE author_id = ? AND (quoted_post_id IS NOT NULL OR quoted_comment_id IS NOT NULL)")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM comments WHERE author_id = ?")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM shares WHERE user_id = ?")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM likes WHERE user_id = ?")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COALESCE(SUM(likes_count), 0) AS cnt FROM posts WHERE author_id = ?")
      .bind(userId)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM bookmarks WHERE user_id = ?")
      .bind(userId)
      .first<{ cnt: number }>(),
  ]);

  return {
    xp: user.xp ?? 0,
    emailVerified: user.email_verified === 1,
    isVerified: user.is_verified === 1,
    hasBio: (user.bio ?? "").trim().length > 0,
    streakDays: user.streak_days ?? 0,
    longestStreakDays: user.longest_streak_days ?? 0,
    lastActiveDay: user.last_active_day ?? null,
    lastCheckinDay: user.last_checkin_day ?? null,
    postsCount: user.posts_count ?? 0,
    originalPostsCount: origPostsRes?.cnt ?? 0,
    repliesCount: repliesRes?.cnt ?? 0,
    repostsMadeCount: (sharesRes?.cnt ?? 0) + (quotePostsRes?.cnt ?? 0),
    likesGivenCount: likesGivenRes?.cnt ?? 0,
    likesReceivedCount: likesReceivedRes?.cnt ?? 0,
    bookmarksCount: bookmarksRes?.cnt ?? 0,
    followersCount: user.followers_count ?? 0,
  };
}

function evaluateBadgeProgress(
  badge: BadgeDefinition,
  m: UserMetricsSnapshot,
): { qualified: boolean; current: number; target: number; progressLabel: string } {
  switch (badge.slug) {
    case "portrait_bearer": {
      const altQualified = m.postsCount >= 3 && m.xp >= 100;
      const qualified = m.emailVerified || altQualified;
      const current = m.emailVerified ? 3 : Math.min(3, m.postsCount);
      return {
        qualified,
        current,
        target: 3,
        progressLabel: m.emailVerified
          ? "Email verified"
          : `${String(Math.min(3, m.postsCount))}/3 Vichars · ${String(Math.min(100, m.xp))}/100 XP`,
      };
    }
    case "canvas_weaver": {
      const qualified = m.xp >= 250 && m.postsCount >= 5 && m.repliesCount >= 5;
      const score =
        (Math.min(250, m.xp) / 250 +
          Math.min(5, m.postsCount) / 5 +
          Math.min(5, m.repliesCount) / 5) /
        3;
      return {
        qualified,
        current: Math.round(score * 100),
        target: 100,
        progressLabel: `${String(Math.min(250, m.xp))}/250 XP · ${String(Math.min(5, m.postsCount))}/5 Vichars · ${String(Math.min(5, m.repliesCount))}/5 Replies`,
      };
    }
    case "scribe": {
      const qualified = m.originalPostsCount >= 10;
      return {
        qualified,
        current: Math.min(10, m.originalPostsCount),
        target: 10,
        progressLabel: `${String(Math.min(10, m.originalPostsCount))}/10 Vichars`,
      };
    }
    case "amplifier": {
      const qualified = m.repostsMadeCount >= 10 && m.likesReceivedCount >= 10;
      const cur = Math.min(10, m.repostsMadeCount) + Math.min(10, m.likesReceivedCount);
      return {
        qualified,
        current: cur,
        target: 20,
        progressLabel: `${String(Math.min(10, m.repostsMadeCount))}/10 Reposts · ${String(Math.min(10, m.likesReceivedCount))}/10 Likes received`,
      };
    }
    case "conversationalist": {
      const qualified = m.repliesCount >= 15;
      return {
        qualified,
        current: Math.min(15, m.repliesCount),
        target: 15,
        progressLabel: `${String(Math.min(15, m.repliesCount))}/15 Replies`,
      };
    }
    case "patron": {
      const qualified = m.likesGivenCount >= 20 && m.bookmarksCount >= 5;
      const cur = Math.min(20, m.likesGivenCount) + Math.min(5, m.bookmarksCount);
      return {
        qualified,
        current: cur,
        target: 25,
        progressLabel: `${String(Math.min(20, m.likesGivenCount))}/20 Likes given · ${String(Math.min(5, m.bookmarksCount))}/5 Bookmarks`,
      };
    }
    case "flame_keeper": {
      const best = Math.max(m.streakDays, m.longestStreakDays);
      const qualified = best >= 7;
      return {
        qualified,
        current: Math.min(7, best),
        target: 7,
        progressLabel: `${String(Math.min(7, best))}/7 day streak`,
      };
    }
    case "resonant_voice": {
      const qualified = m.followersCount >= 10 || m.likesReceivedCount >= 50;
      const pct = Math.max(
        Math.min(100, Math.round((m.followersCount / 10) * 100)),
        Math.min(100, Math.round((m.likesReceivedCount / 50) * 100)),
      );
      return {
        qualified,
        current: pct,
        target: 100,
        progressLabel: `${String(m.followersCount)}/10 Followers or ${String(m.likesReceivedCount)}/50 Likes received`,
      };
    }
  }
}

function getUtcDayString(date = new Date()): string {
  return date.toISOString().slice(0, 10);
}

function getYesterdayUtcDayString(date = new Date()): string {
  return new Date(date.getTime() - 86_400_000).toISOString().slice(0, 10);
}

/**
 * Awards XP, updates consecutive active-day streak, and automatically unlocks any newly qualified badges.
 * Safe to invoke after any write action; never throws to break the parent request.
 */
export async function awardXpAndSyncBadges(
  db: D1Database,
  userId: string,
  xpDelta: number,
  options?: { touchStreak?: boolean; isCheckin?: boolean },
): Promise<{ xp: number; streakDays: number; newlyUnlocked: BadgeSlug[] }> {
  const snapshot = await loadUserMetricsSnapshot(db, userId);
  if (snapshot === null) {
    return { xp: 0, streakDays: 0, newlyUnlocked: [] };
  }

  // Lazy backfill for pre-gamification accounts so existing activity counts cleanly once.
  let baseXp = snapshot.xp;
  if (baseXp === 0) {
    const computedBaseline =
      snapshot.originalPostsCount * 20 +
      snapshot.repliesCount * 10 +
      snapshot.likesReceivedCount * 5 +
      snapshot.followersCount * 10 +
      (snapshot.emailVerified ? 30 : 0) +
      (snapshot.hasBio ? 25 : 0);
    if (computedBaseline > 0) {
      baseXp = computedBaseline;
    }
  }

  let nextXp = baseXp + Math.max(0, xpDelta);
  let nextStreak = snapshot.streakDays;
  let nextLongest = snapshot.longestStreakDays;
  let nextActiveDay = snapshot.lastActiveDay;
  let nextCheckinDay = snapshot.lastCheckinDay;

  const today = getUtcDayString();
  const yesterday = getYesterdayUtcDayString();

  if (options?.touchStreak === true || options?.isCheckin === true) {
    if (snapshot.lastActiveDay !== today) {
      nextStreak = snapshot.lastActiveDay === yesterday ? snapshot.streakDays + 1 : 1;
      nextLongest = Math.max(nextLongest, nextStreak);
      nextActiveDay = today;
      // Milestone streak bonus
      if (nextStreak === 3 || nextStreak === 7 || nextStreak === 14 || nextStreak === 30) {
        nextXp += 25;
      }
    }
  }
  if (options?.isCheckin === true) {
    nextCheckinDay = today;
  }

  const earnedMapRows = await db
    .prepare("SELECT badge_slug FROM user_badges WHERE user_id = ?")
    .bind(userId)
    .all<{ badge_slug: string }>()
    .catch(() => ({ results: [] as { badge_slug: string }[] }));
  const earnedSet = new Set(earnedMapRows.results.map((r) => r.badge_slug));

  const updatedMetrics: UserMetricsSnapshot = {
    ...snapshot,
    xp: nextXp,
    streakDays: nextStreak,
    longestStreakDays: nextLongest,
    lastActiveDay: nextActiveDay,
    lastCheckinDay: nextCheckinDay,
  };

  const nowIso = new Date().toISOString();
  const newlyUnlocked: BadgeSlug[] = [];

  for (const badge of BADGE_CATALOG) {
    if (earnedSet.has(badge.slug)) {
      continue;
    }
    const evalRes = evaluateBadgeProgress(badge, updatedMetrics);
    if (evalRes.qualified) {
      const insertRes = await db
        .prepare("INSERT OR IGNORE INTO user_badges (user_id, badge_slug, earned_at) VALUES (?, ?, ?)")
        .bind(userId, badge.slug, nowIso)
        .run();
      if ((insertRes.meta.changes ?? 0) > 0) {
        earnedSet.add(badge.slug);
        newlyUnlocked.push(badge.slug);
        nextXp += badge.xpBonus;
        updatedMetrics.xp = nextXp;
      }
    }
  }

  await db
    .prepare(
      `UPDATE users
       SET xp = ?, streak_days = ?, longest_streak_days = ?, last_active_day = ?, last_checkin_day = ?
       WHERE id = ?`,
    )
    .bind(nextXp, nextStreak, nextLongest, nextActiveDay, nextCheckinDay, userId)
    .run();

  return { xp: nextXp, streakDays: nextStreak, newlyUnlocked };
}

export interface PublicBadgeItem {
  slug: BadgeSlug;
  name: string;
  icon: string;
  category: BadgeDefinition["category"];
  taskSummary: string;
  perkSummary: string;
  xpBonus: number;
  earned: boolean;
  earnedAt: string | null;
  current: number;
  target: number;
  progressPct: number;
  progressLabel: string;
}

export interface UserGamificationSummary {
  xp: number;
  level: number;
  levelTitle: string;
  levelSanskrit: string;
  currentLevelXp: number;
  nextLevelXp: number | null;
  levelProgressPct: number;
  streakDays: number;
  longestStreakDays: number;
  checkedInToday: boolean;
  isVerified: boolean;
  abilities: EffectiveAbilities;
  badges: PublicBadgeItem[];
  earnedBadges: PublicBadgeItem[];
}

/** Builds a user's complete gamification profile (syncing any newly eligible badges on read). */
export async function loadUserGamificationSummary(
  db: D1Database,
  userId: string,
): Promise<UserGamificationSummary | null> {
  // Sync baseline XP & newly earned badges before returning summary.
  await awardXpAndSyncBadges(db, userId, 0);

  const snapshot = await loadUserMetricsSnapshot(db, userId);
  if (snapshot === null) {
    return null;
  }

  const earnedRows = await db
    .prepare("SELECT badge_slug, earned_at FROM user_badges WHERE user_id = ? ORDER BY earned_at ASC")
    .bind(userId)
    .all<{ badge_slug: string; earned_at: string }>()
    .catch(() => ({ results: [] as { badge_slug: string; earned_at: string }[] }));

  const earnedAtMap = new Map<string, string>();
  for (const r of earnedRows.results) {
    earnedAtMap.set(r.badge_slug, r.earned_at);
  }
  const earnedSet = new Set(earnedAtMap.keys());
  const abilities = computeEffectiveAbilities(snapshot.isVerified, earnedSet);
  const levelInfo = resolveLevelFromXp(snapshot.xp);
  const today = getUtcDayString();

  const badges: PublicBadgeItem[] = BADGE_CATALOG.map((badge) => {
    const evalRes = evaluateBadgeProgress(badge, snapshot);
    const earned = earnedSet.has(badge.slug);
    const progressPct = earned
      ? 100
      : Math.min(100, Math.round((evalRes.current / Math.max(1, evalRes.target)) * 100));
    return {
      slug: badge.slug,
      name: badge.name,
      icon: badge.icon,
      category: badge.category,
      taskSummary: badge.taskSummary,
      perkSummary: badge.perkSummary,
      xpBonus: badge.xpBonus,
      earned,
      earnedAt: earnedAtMap.get(badge.slug) ?? null,
      current: evalRes.current,
      target: evalRes.target,
      progressPct,
      progressLabel: evalRes.progressLabel,
    };
  });

  return {
    xp: levelInfo.xp,
    level: levelInfo.level,
    levelTitle: levelInfo.title,
    levelSanskrit: levelInfo.sanskritTitle,
    currentLevelXp: levelInfo.currentLevelXp,
    nextLevelXp: levelInfo.nextLevelXp,
    levelProgressPct: levelInfo.progressPct,
    streakDays: snapshot.streakDays,
    longestStreakDays: snapshot.longestStreakDays,
    checkedInToday: snapshot.lastCheckinDay === today,
    isVerified: snapshot.isVerified,
    abilities,
    badges,
    earnedBadges: badges.filter((b) => b.earned),
  };
}
