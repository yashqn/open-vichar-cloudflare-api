import { Hono } from "hono";
import { requireAuth } from "../security/auth-middleware.js";
import {
  awardXpAndSyncBadges,
  BADGE_CATALOG,
  LEVEL_TABLE,
  loadUserGamificationSummary,
  resolveLevelFromXp,
} from "../security/gamification.js";
import type { AppBindings } from "../types.js";

/** Registers Gamification routes: user XP/quests progress, daily check-in, public profile badges, and leaderboard. */
export function createGamificationRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/catalog", (c) => {
    return c.json({
      levels: LEVEL_TABLE,
      badges: BADGE_CATALOG,
    });
  });

  app.get("/me", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const summary = await loadUserGamificationSummary(c.env.DB, authUser.id);
    if (summary === null) {
      return c.json({ error: "User not found." }, 404);
    }
    return c.json({ gamification: summary });
  });

  app.post("/checkin", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const today = new Date().toISOString().slice(0, 10);
    const existing = await c.env.DB.prepare("SELECT last_checkin_day FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<{ last_checkin_day: string | null }>();
    if (existing === null) {
      return c.json({ error: "User not found." }, 404);
    }
    if (existing.last_checkin_day === today) {
      const summary = await loadUserGamificationSummary(c.env.DB, authUser.id);
      return c.json({
        alreadyCheckedIn: true,
        xpAwarded: 0,
        newlyUnlocked: [],
        gamification: summary,
      });
    }

    const res = await awardXpAndSyncBadges(c.env.DB, authUser.id, 15, {
      touchStreak: true,
      isCheckin: true,
    });
    const summary = await loadUserGamificationSummary(c.env.DB, authUser.id);
    return c.json({
      alreadyCheckedIn: false,
      xpAwarded: 15,
      newlyUnlocked: res.newlyUnlocked,
      gamification: summary,
    });
  });

  app.get("/user/:username", async (c) => {
    const usernameLower = (c.req.param("username") ?? "").trim().toLowerCase();
    const userRow = await c.env.DB.prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(usernameLower)
      .first<{ id: string }>();
    if (userRow === null) {
      return c.json({ error: "User not found." }, 404);
    }
    const summary = await loadUserGamificationSummary(c.env.DB, userRow.id);
    if (summary === null) {
      return c.json({ error: "User not found." }, 404);
    }
    return c.json({ gamification: summary });
  });

  app.get("/leaderboard", async (c) => {
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "20", 10) || 20, 1), 50);
    const rows = await c.env.DB.prepare(
      `SELECT u.id, u.username, u.display_name, u.avatar_url, u.is_verified,
              u.xp, u.streak_days, u.posts_count, u.followers_count,
              (SELECT COUNT(*) FROM user_badges ub WHERE ub.user_id = u.id) AS badges_count
       FROM users u
       WHERE u.suspended = 0
       ORDER BY u.xp DESC, u.posts_count DESC, u.created_at ASC
       LIMIT ?`,
    )
      .bind(limit)
      .all<{
        id: string;
        username: string;
        display_name: string;
        avatar_url: string | null;
        is_verified: number;
        xp: number;
        streak_days: number;
        posts_count: number;
        followers_count: number;
        badges_count: number;
      }>();

    const userIds = rows.results.map((r) => r.id);
    const badgesByUser = new Map<string, string[]>();
    if (userIds.length > 0) {
      const ph = userIds.map(() => "?").join(", ");
      const bRows = await c.env.DB.prepare(
        `SELECT user_id, badge_slug FROM user_badges WHERE user_id IN (${ph}) ORDER BY earned_at ASC`,
      )
        .bind(...userIds)
        .all<{ user_id: string; badge_slug: string }>()
        .catch(() => ({ results: [] as { user_id: string; badge_slug: string }[] }));
      for (const b of bRows.results) {
        const list = badgesByUser.get(b.user_id) ?? [];
        list.push(b.badge_slug);
        badgesByUser.set(b.user_id, list);
      }
    }

    const catalogMap = new Map(BADGE_CATALOG.map((b) => [b.slug, b]));

    return c.json({
      leaderboard: rows.results.map((row, index) => {
        const lv = resolveLevelFromXp(row.xp ?? 0);
        const slugs = badgesByUser.get(row.id) ?? [];
        return {
          rank: index + 1,
          id: row.id,
          username: row.username,
          displayName: row.display_name,
          avatarUrl: row.avatar_url,
          isVerified: row.is_verified === 1,
          xp: lv.xp,
          level: lv.level,
          levelTitle: lv.title,
          levelSanskrit: lv.sanskritTitle,
          streakDays: row.streak_days ?? 0,
          postsCount: row.posts_count ?? 0,
          followersCount: row.followers_count ?? 0,
          badgesCount: row.badges_count ?? slugs.length,
          badges: slugs
            .map((slug) => catalogMap.get(slug as (typeof BADGE_CATALOG)[number]["slug"]))
            .filter((b): b is (typeof BADGE_CATALOG)[number] => b !== undefined)
            .map((b) => ({ slug: b.slug, name: b.name, icon: b.icon })),
        };
      }),
    });
  });

  return app;
}
