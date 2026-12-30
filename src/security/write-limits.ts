import type { Context } from "hono";
import type { AppBindings } from "../types.js";
import { enforceRateLimitDetailed } from "./auth-middleware.js";
import {
  BASE_UNVERIFIED_QUOTAS,
  resolveUserAbilities,
  VERIFIED_QUOTAS,
} from "./gamification.js";

/** Supported write actions governed by tiered per-user quotas. */
export type WriteLimitAction = "post" | "repost" | "comment" | "like" | "bookmark";

export interface WriteLimitRule {
  scope: string;
  windowSeconds: number;
  periodLabel: "hour" | "day";
  actionLabel: string;
  unverifiedMax: number;
  verifiedMax: number;
  boostHint: string;
}

/**
 * Tiered write quotas protecting platform quality and D1 write budgets:
 * - Unverified base quotas: posts 5/day, reposts + quote reposts 10/day, comments 10/day,
 *   likes 10/hour, bookmarks 10/day.
 * - Earned badges progressively unlock higher daily/hourly quotas.
 * - Verified accounts (`is_verified = 1`): 10x higher limits across every write action.
 */
export const WRITE_LIMIT_RULES: Record<WriteLimitAction, WriteLimitRule> = {
  post: {
    scope: "write:post:day",
    windowSeconds: 86_400,
    periodLabel: "day",
    actionLabel: "post",
    unverifiedMax: BASE_UNVERIFIED_QUOTAS.post,
    verifiedMax: VERIFIED_QUOTAS.post,
    boostHint: "Earn the Scribe, Flame Keeper, or Resonant Voice badge in Quests—or get Verified",
  },
  repost: {
    scope: "write:repost:day",
    windowSeconds: 86_400,
    periodLabel: "day",
    actionLabel: "repost & quote repost",
    unverifiedMax: BASE_UNVERIFIED_QUOTAS.repost,
    verifiedMax: VERIFIED_QUOTAS.repost,
    boostHint: "Earn the Amplifier or Resonant Voice badge in Quests—or get Verified",
  },
  comment: {
    scope: "write:comment:day",
    windowSeconds: 86_400,
    periodLabel: "day",
    actionLabel: "comment",
    unverifiedMax: BASE_UNVERIFIED_QUOTAS.comment,
    verifiedMax: VERIFIED_QUOTAS.comment,
    boostHint: "Earn the Conversationalist badge in Quests—or get Verified",
  },
  like: {
    scope: "write:like:hour",
    windowSeconds: 3_600,
    periodLabel: "hour",
    actionLabel: "like",
    unverifiedMax: BASE_UNVERIFIED_QUOTAS.like,
    verifiedMax: VERIFIED_QUOTAS.like,
    boostHint: "Earn the Patron of Thought or Flame Keeper badge in Quests—or get Verified",
  },
  bookmark: {
    scope: "write:bookmark:day",
    windowSeconds: 86_400,
    periodLabel: "day",
    actionLabel: "bookmark",
    unverifiedMax: BASE_UNVERIFIED_QUOTAS.bookmark,
    verifiedMax: VERIFIED_QUOTAS.bookmark,
    boostHint: "Earn the Patron of Thought badge in Quests—or get Verified",
  },
};

function formatWaitDuration(seconds: number): string {
  if (seconds < 60) {
    return "under a minute";
  }
  const totalMinutes = Math.ceil(seconds / 60);
  const hours = Math.floor(totalMinutes / 60);
  const mins = totalMinutes % 60;
  if (hours === 0) {
    return `${String(mins)}m`;
  }
  if (mins === 0) {
    return `${String(hours)}h`;
  }
  return `${String(hours)}h ${String(mins)}m`;
}

/**
 * Enforces the tiered + badge-boosted write quota for the currently authenticated user.
 * Sets standard `X-RateLimit-Limit` / `X-RateLimit-Remaining` headers (and `Retry-After` on 429)
 * and returns a ready-to-send `429` JSON `Response` when exceeded, or `null` when allowed.
 */
export async function enforceWriteQuota(
  c: Context<AppBindings>,
  action: WriteLimitAction,
): Promise<Response | null> {
  const authUser = c.get("authUser");
  if (authUser === null) {
    return c.json({ error: "Authentication required." }, 401);
  }

  const rule = WRITE_LIMIT_RULES[action];
  const isVerified = authUser.isVerified === true;
  const abilities = await resolveUserAbilities(c.env.DB, authUser.id, isVerified);
  const maxRequests = abilities.limits[action];

  const result = await enforceRateLimitDetailed(
    c,
    rule.scope,
    maxRequests,
    rule.windowSeconds,
    authUser.id,
  );

  c.header("X-RateLimit-Limit", String(result.limit));
  c.header("X-RateLimit-Remaining", String(result.remaining));

  if (result.allowed) {
    return null;
  }

  c.header("Retry-After", String(result.retryAfterSeconds));
  const wait = formatWaitDuration(result.retryAfterSeconds);
  const windowWord = rule.periodLabel === "hour" ? "Hourly" : "Daily";
  const message = isVerified
    ? `${windowWord} ${rule.actionLabel} limit reached (${String(maxRequests)}/${rule.periodLabel}). Try again in ${wait}.`
    : `${windowWord} ${rule.actionLabel} limit reached (${String(maxRequests)}/${rule.periodLabel}). ${rule.boostHint} (up to ${String(rule.verifiedMax)}/${rule.periodLabel}). Try again in ${wait}.`;

  return c.json(
    {
      error: message,
      code: "RATE_LIMIT_EXCEEDED",
      action,
      limit: result.limit,
      windowSeconds: rule.windowSeconds,
      retryAfterSeconds: result.retryAfterSeconds,
      verifiedLimit: rule.verifiedMax,
    },
    429,
  );
}
