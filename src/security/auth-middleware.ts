import type { Context, MiddlewareHandler } from "hono";
import type { AppBindings, ResolvedAuthz, RoleSummary } from "../types.js";
import { clearAuthCookies, readAccessCookie } from "./cookies.js";
import { generateId, verifyAccessToken } from "./crypto.js";
import { expandEffectivePermissions, hasAnyPermission, type Permission } from "./permissions.js";

/** Resolves live user roles, effective permissions, and suspension state from D1. */
export async function resolveUserAuthorization(
  db: D1Database,
  userId: string,
): Promise<ResolvedAuthz | null> {
  const userRow = await db
    .prepare("SELECT id, username, suspended FROM users WHERE id = ?")
    .bind(userId)
    .first<{ id: string; username: string; suspended: number }>();

  if (userRow === null) {
    return null;
  }

  const roleRows = await db
    .prepare(
      `SELECT r.id, r.slug, r.name, r.permissions_json
       FROM roles r
       INNER JOIN user_roles ur ON ur.role_id = r.id
       WHERE ur.user_id = ?
       ORDER BY r.is_system DESC, r.name ASC`,
    )
    .bind(userId)
    .all<{ id: string; slug: string; name: string; permissions_json: string }>();

  const roles: RoleSummary[] = [];
  const rawPerms: Permission[] = [];

  for (const row of roleRows.results) {
    roles.push({ id: row.id, slug: row.slug, name: row.name });
    try {
      const parsed = JSON.parse(row.permissions_json) as Permission[];
      if (Array.isArray(parsed)) {
        rawPerms.push(...parsed);
      }
    } catch {
      // Ignore malformed JSON defensively.
    }
  }

  const permissions = expandEffectivePermissions(rawPerms);
  return {
    userId: userRow.id,
    username: userRow.username,
    suspended: userRow.suspended === 1,
    roles,
    permissions,
    isAdmin: permissions.includes("platform:admin"),
  };
}

/** Resolves role summaries for a batch of user IDs in one D1 query (avoids N+1 queries). */
export async function resolveUsersRolesMap(
  db: D1Database,
  userIds: readonly string[],
): Promise<Map<string, RoleSummary[]>> {
  const result = new Map<string, RoleSummary[]>();
  for (const id of userIds) {
    result.set(id, []);
  }
  if (userIds.length === 0) {
    return result;
  }
  const placeholders = userIds.map(() => "?").join(", ");
  const rows = await db
    .prepare(
      `SELECT ur.user_id, r.id, r.slug, r.name
       FROM user_roles ur
       INNER JOIN roles r ON r.id = ur.role_id
       WHERE ur.user_id IN (${placeholders})`,
    )
    .bind(...userIds)
    .all<{ user_id: string; id: string; slug: string; name: string }>();

  for (const row of rows.results) {
    const list = result.get(row.user_id);
    if (list !== undefined) {
      list.push({ id: row.id, slug: row.slug, name: row.name });
    }
  }
  return result;
}

/** Best-effort JWT cookie verification for public endpoints (`authUser` is `null` if logged out). */
export const optionalAuth: MiddlewareHandler<AppBindings> = async (c, next) => {
  const token = readAccessCookie(c);
  if (token) {
    const verified = await verifyAccessToken(token, c.env.JWT_ACCESS_SECRET);
    c.set("authUser", verified);
  } else {
    c.set("authUser", null);
  }
  await next();
};

/**
 * Strict auth middleware: verifies JWT cookie AND checks D1 live so deleted or suspended
 * accounts are rejected immediately even before access-token expiration.
 */
export const requireAuth: MiddlewareHandler<AppBindings> = async (c, next) => {
  const token = readAccessCookie(c);
  const verified = token ? await verifyAccessToken(token, c.env.JWT_ACCESS_SECRET) : null;
  if (verified === null) {
    return c.json({ error: "Authentication required." }, 401);
  }

  const account = await c.env.DB.prepare("SELECT id, suspended, is_verified FROM users WHERE id = ?")
    .bind(verified.id)
    .first<{ id: string; suspended: number; is_verified: number }>();

  if (account === null) {
    clearAuthCookies(c);
    return c.json({ error: "User not found." }, 401);
  }
  if (account.suspended === 1) {
    clearAuthCookies(c);
    return c.json({ error: "This account has been suspended." }, 403);
  }

  c.set("authUser", { ...verified, isVerified: account.is_verified === 1 });
  await next();
};

/** Enforces live RBAC permission checks on Admin Console & moderation routes. */
export function requireAnyPermission(
  required: readonly Permission[],
): MiddlewareHandler<AppBindings> {
  return async (c, next) => {
    const authUser = c.get("authUser");
    if (authUser === null) {
      return c.json({ error: "Authentication required." }, 401);
    }
    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
    if (authz === null) {
      return c.json({ error: "User not found." }, 401);
    }
    if (authz.suspended) {
      clearAuthCookies(c);
      return c.json({ error: "This account has been suspended." }, 403);
    }
    if (!hasAnyPermission(authz.permissions, required)) {
      return c.json({ error: "You do not have permission to perform this action." }, 403);
    }
    c.set("authz", authz);
    await next();
  };
}

export interface RateLimitCheckResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * Detailed D1-backed fixed-window rate limiter returning remaining quota and retry-after seconds.
 * Pass `subjectKey` (e.g. authenticated user ID) for per-user write limits; defaults to client IP.
 */
export async function enforceRateLimitDetailed(
  c: Context<AppBindings>,
  scope: string,
  maxRequests: number,
  windowSeconds = 60,
  subjectKey?: string,
): Promise<RateLimitCheckResult> {
  const subject =
    subjectKey ?? c.req.header("cf-connecting-ip") ?? c.req.header("x-forwarded-for") ?? "unknown";
  const bucketKey = `${scope}:${subject}`;
  const nowSec = Math.floor(Date.now() / 1000);
  const existing = await c.env.DB.prepare(
    "SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?",
  )
    .bind(bucketKey)
    .first<{ count: number; reset_at: number }>();

  // Opportunistically prune expired rate-limit & session rows (~2% of calls) in the background
  // to keep D1 storage lean without burning extra cron quota.
  if (Math.random() < 0.02) {
    const prunePromise = Promise.all([
      c.env.DB.prepare("DELETE FROM rate_limits WHERE reset_at < ?").bind(nowSec - 300).run(),
      c.env.DB.prepare("DELETE FROM refresh_tokens WHERE expires_at < ?")
        .bind(new Date(Date.now() - 86_400_000).toISOString())
        .run(),
    ]).catch(() => undefined);
    try {
      c.executionCtx.waitUntil(prunePromise);
    } catch {
      void prunePromise;
    }
  }

  if (existing === null || existing.reset_at <= nowSec) {
    await c.env.DB.prepare(
      "INSERT OR REPLACE INTO rate_limits (bucket_key, count, reset_at) VALUES (?, 1, ?)",
    )
      .bind(bucketKey, nowSec + windowSeconds)
      .run();
    return {
      allowed: true,
      limit: maxRequests,
      remaining: Math.max(0, maxRequests - 1),
      retryAfterSeconds: windowSeconds,
    };
  }

  const retryAfterSeconds = Math.max(1, existing.reset_at - nowSec);
  if (existing.count >= maxRequests) {
    return {
      allowed: false,
      limit: maxRequests,
      remaining: 0,
      retryAfterSeconds,
    };
  }

  await c.env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?")
    .bind(bucketKey)
    .run();
  return {
    allowed: true,
    limit: maxRequests,
    remaining: Math.max(0, maxRequests - (existing.count + 1)),
    retryAfterSeconds,
  };
}

/**
 * Lightweight D1-backed fixed-window rate limiter for auth, OTP, and write endpoints
 * so abuse limits persist across Workers isolates globally.
 */
export async function enforceRateLimit(
  c: Context<AppBindings>,
  scope: string,
  maxRequests: number,
  windowSeconds = 60,
  subjectKey?: string,
): Promise<boolean> {
  const result = await enforceRateLimitDetailed(c, scope, maxRequests, windowSeconds, subjectKey);
  return result.allowed;
}

/** Records an administrative or moderation action in the D1 `audit_logs` table. */
export async function recordAuditLog(
  db: D1Database,
  entry: {
    actorId: string;
    actorUsername: string;
    action: string;
    targetType: "role" | "user" | "post" | "comment" | "report" | "platform";
    targetId?: string | null;
    summary: string;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO audit_logs (id, actor_id, actor_username, action, target_type, target_id, summary, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      generateId(),
      entry.actorId,
      entry.actorUsername,
      entry.action,
      entry.targetType,
      entry.targetId ?? null,
      entry.summary,
      new Date().toISOString(),
    )
    .run();
}
