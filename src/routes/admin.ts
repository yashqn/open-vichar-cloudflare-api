import { Hono, type Context } from "hono";
import {
  POST_JOIN_SELECT,
  toPublicPost,
  toPublicUser,
  type PostJoinedRow,
  type UserRow,
} from "../db/queries.js";
import {
  optionalAuth,
  recordAuditLog,
  requireAnyPermission,
  requireAuth,
  resolveUserAuthorization,
  resolveUsersRolesMap,
} from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { fetchGa4AnalyticsReport } from "../security/ga4.js";
import {
  buildInviteEmailHtml,
  generateInviteCode,
  loadInviteSettings,
  normalizeInviteCode,
  type InviteCodeRow,
} from "../security/invites.js";
import { ALL_PERMISSIONS, PERMISSION_CATALOG, type Permission } from "../security/permissions.js";
import { sendTransactionalEmail } from "../security/smtp-gmail.js";
import {
  assignUserRolesBodySchema,
  createRoleBodySchema,
  resolveReportBodySchema,
  setFeaturedWeekBodySchema,
  suspendUserBodySchema,
  updateRoleBodySchema,
} from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Counts non-suspended users holding any role that grants `platform:admin`. */
async function countActiveAdmins(db: D1Database): Promise<number> {
  const res = await db
    .prepare(
      `SELECT COUNT(DISTINCT u.id) AS cnt
       FROM users u
       INNER JOIN user_roles ur ON ur.user_id = u.id
       INNER JOIN roles r ON r.id = ur.role_id
       WHERE u.suspended = 0 AND r.permissions_json LIKE '%"platform:admin"%'`,
    )
    .first<{ cnt: number }>();
  return res?.cnt ?? 0;
}

function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, "\\$&");
}

/** Registers RBAC Admin Console routes: bootstrap, roles CRUD, user management, badges, and moderation. */
export function createAdminRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/bootstrap-status", optionalAuth, async (c) => {
    const activeAdmins = await countActiveAdmins(c.env.DB);
    const hasAdmin = activeAdmins > 0;
    const configured = (c.env.ADMIN_USERNAMES ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    const viewer = c.get("authUser")?.username.toLowerCase();
    const canBootstrap =
      !hasAdmin && viewer !== undefined && (configured.length === 0 || configured.includes(viewer));
    return c.json({ hasAdmin, canBootstrap });
  });

  app.post("/bootstrap", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    if ((await countActiveAdmins(c.env.DB)) > 0) {
      return c.json(
        { error: "A platform admin already exists. Ask an admin to assign your role." },
        403,
      );
    }
    const configured = (c.env.ADMIN_USERNAMES ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    if (configured.length > 0 && !configured.includes(authUser.username.toLowerCase())) {
      return c.json(
        { error: "Only usernames listed in ADMIN_USERNAMES can claim the initial admin role." },
        403,
      );
    }

    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      "INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_at) VALUES (?, 'role_system_admin', ?)",
    )
      .bind(authUser.id, nowIso)
      .run();

    await recordAuditLog(c.env.DB, {
      actorId: authUser.id,
      actorUsername: authUser.username,
      action: "admin.bootstrap",
      targetType: "platform",
      targetId: authUser.id,
      summary: `@${authUser.username} claimed the initial Platform Admin role.`,
    });

    const userRow = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
    return c.json({
      ok: true,
      user: toPublicUser(userRow as UserRow, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.get("/permissions", requireAuth, requireAnyPermission(ALL_PERMISSIONS), (c) => {
    return c.json({ permissions: PERMISSION_CATALOG });
  });

  app.get("/stats", requireAuth, requireAnyPermission(["stats:read"]), async (c) => {
    const [
      users,
      verifiedUsers,
      posts,
      comments,
      likes,
      reposts,
      roles,
      suspended,
      openReports,
      pendingWaitlist,
      logs,
    ] = await Promise.all([
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users WHERE is_verified = 1").first<{
        cnt: number;
      }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM posts").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM comments").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM likes").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM shares").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM roles").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users WHERE suspended = 1").first<{
        cnt: number;
      }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM reports WHERE status = 'open'").first<{
        cnt: number;
      }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM waitlist_entries WHERE status = 'pending'")
        .first<{ cnt: number }>()
        .catch(() => null),
      c.env.DB.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 30").all<{
        id: string;
        actor_id: string;
        actor_username: string;
        action: string;
        target_type: "role" | "user" | "post" | "comment" | "report" | "platform";
        target_id: string | null;
        summary: string;
        created_at: string;
      }>(),
    ]);

    return c.json({
      stats: {
        usersCount: users?.cnt ?? 0,
        verifiedUsersCount: verifiedUsers?.cnt ?? 0,
        postsCount: posts?.cnt ?? 0,
        commentsCount: comments?.cnt ?? 0,
        likesCount: likes?.cnt ?? 0,
        repostsCount: reposts?.cnt ?? 0,
        rolesCount: roles?.cnt ?? 0,
        suspendedUsersCount: suspended?.cnt ?? 0,
        openReportsCount: openReports?.cnt ?? 0,
        pendingWaitlistCount: pendingWaitlist?.cnt ?? 0,
      },
      recentAuditLogs: logs.results.map((l) => ({
        id: l.id,
        actorId: l.actor_id,
        actorUsername: l.actor_username,
        action: l.action,
        targetType: l.target_type,
        targetId: l.target_id,
        summary: l.summary,
        createdAt: l.created_at,
      })),
    });
  });

  // Roles list with assigned members
  app.get("/roles", requireAuth, requireAnyPermission(["roles:read", "roles:manage", "users:assign_roles"]), async (c) => {
    const [rolesRes, membersRes] = await Promise.all([
      c.env.DB.prepare("SELECT * FROM roles ORDER BY is_system DESC, name ASC").all<{
        id: string;
        slug: string;
        name: string;
        description: string;
        permissions_json: string;
        is_system: number;
        created_at: string;
        updated_at: string;
      }>(),
      c.env.DB.prepare(
        `SELECT ur.role_id, u.id, u.username, u.display_name, u.avatar_url, u.is_verified, u.suspended
         FROM user_roles ur INNER JOIN users u ON u.id = ur.user_id
         ORDER BY u.username_lower ASC`,
      ).all<{
        role_id: string;
        id: string;
        username: string;
        display_name: string;
        avatar_url: string | null;
        is_verified: number;
        suspended: number;
      }>(),
    ]);

    const userRoleIdsMap = new Map<string, string[]>();
    for (const m of membersRes.results) {
      const list = userRoleIdsMap.get(m.id) ?? [];
      list.push(m.role_id);
      userRoleIdsMap.set(m.id, list);
    }

    const membersByRole = new Map<string, Array<{
      id: string;
      username: string;
      displayName: string;
      avatarUrl: string | null;
      isVerified: boolean;
      suspended: boolean;
      roleIds: string[];
    }>>();
    for (const m of membersRes.results) {
      const list = membersByRole.get(m.role_id) ?? [];
      list.push({
        id: m.id,
        username: m.username,
        displayName: m.display_name,
        avatarUrl: m.avatar_url ?? null,
        isVerified: m.is_verified === 1,
        suspended: m.suspended === 1,
        roleIds: userRoleIdsMap.get(m.id) ?? [m.role_id],
      });
      membersByRole.set(m.role_id, list);
    }

    return c.json({
      roles: rolesRes.results.map((r) => {
        const members = membersByRole.get(r.id) ?? [];
        return {
          id: r.id,
          slug: r.slug,
          name: r.name,
          description: r.description,
          permissions: JSON.parse(r.permissions_json) as Permission[],
          isSystem: r.is_system === 1,
          usersCount: members.length,
          members,
          createdAt: r.created_at,
          updatedAt: r.updated_at,
        };
      }),
    });
  });

  app.post("/roles", requireAuth, requireAnyPermission(["roles:manage"]), async (c) => {
    const authz = c.get("authz")!;
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = createRoleBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    // Privilege escalation guard: non-admins cannot grant `platform:admin`.
    if (!authz.isAdmin && parsed.data.permissions.includes("platform:admin")) {
      return c.json({ error: "Only Platform Admins can grant the platform:admin permission." }, 403);
    }

    const existing = await c.env.DB.prepare("SELECT id FROM roles WHERE slug = ?")
      .bind(parsed.data.slug)
      .first();
    if (existing !== null) {
      return c.json({ error: `Role slug "${parsed.data.slug}" already exists.` }, 409);
    }

    const roleId = generateId();
    const nowIso = new Date().toISOString();
    const uniquePerms = Array.from(new Set(parsed.data.permissions));
    await c.env.DB.prepare(
      `INSERT INTO roles (id, slug, name, description, permissions_json, is_system, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
    )
      .bind(
        roleId,
        parsed.data.slug,
        parsed.data.name,
        parsed.data.description ?? "",
        JSON.stringify(uniquePerms),
        nowIso,
        nowIso,
      )
      .run();

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "role.create",
      targetType: "role",
      targetId: roleId,
      summary: `@${authz.username} created role "${parsed.data.name}" (${parsed.data.slug})`,
    });

    return c.json(
      {
        role: {
          id: roleId,
          slug: parsed.data.slug,
          name: parsed.data.name,
          description: parsed.data.description ?? "",
          permissions: uniquePerms,
          isSystem: false,
          usersCount: 0,
          members: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
      201,
    );
  });

  app.patch("/roles/:id", requireAuth, requireAnyPermission(["roles:manage"]), async (c) => {
    const authz = c.get("authz")!;
    const roleId = c.req.param("id");
    const existing = await c.env.DB.prepare("SELECT * FROM roles WHERE id = ?")
      .bind(roleId)
      .first<{
        id: string;
        slug: string;
        name: string;
        description: string;
        permissions_json: string;
        is_system: number;
        created_at: string;
      }>();
    if (existing === null) {
      return c.json({ error: "Role not found." }, 404);
    }
    if (existing.is_system === 1) {
      return c.json({ error: "The built-in Platform Admin role cannot be modified." }, 403);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = updateRoleBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }
    if (!authz.isAdmin && parsed.data.permissions?.includes("platform:admin")) {
      return c.json({ error: "Only Platform Admins can grant platform:admin." }, 403);
    }

    const nextName = parsed.data.name ?? existing.name;
    const nextDesc = parsed.data.description ?? existing.description;
    const nextPerms = parsed.data.permissions
      ? Array.from(new Set(parsed.data.permissions))
      : (JSON.parse(existing.permissions_json) as Permission[]);
    const nowIso = new Date().toISOString();

    await c.env.DB.prepare(
      "UPDATE roles SET name = ?, description = ?, permissions_json = ?, updated_at = ? WHERE id = ?",
    )
      .bind(nextName, nextDesc, JSON.stringify(nextPerms), nowIso, roleId)
      .run();

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "role.update",
      targetType: "role",
      targetId: roleId,
      summary: `@${authz.username} updated role "${nextName}"`,
    });

    return c.json({
      role: {
        id: existing.id,
        slug: existing.slug,
        name: nextName,
        description: nextDesc,
        permissions: nextPerms,
        isSystem: false,
        createdAt: existing.created_at,
        updatedAt: nowIso,
      },
    });
  });

  app.delete("/roles/:id", requireAuth, requireAnyPermission(["roles:manage"]), async (c) => {
    const authz = c.get("authz")!;
    const roleId = c.req.param("id");
    const existing = await c.env.DB.prepare("SELECT id, name, is_system FROM roles WHERE id = ?")
      .bind(roleId)
      .first<{ id: string; name: string; is_system: number }>();
    if (existing === null) {
      return c.json({ error: "Role not found." }, 404);
    }
    if (existing.is_system === 1) {
      return c.json({ error: "The built-in Platform Admin role cannot be deleted." }, 403);
    }

    await c.env.DB.prepare("DELETE FROM roles WHERE id = ?").bind(roleId).run();
    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "role.delete",
      targetType: "role",
      targetId: roleId,
      summary: `@${authz.username} deleted role "${existing.name}"`,
    });
    return c.json({ ok: true });
  });

  app.get("/users", requireAuth, requireAnyPermission(["users:read", "users:assign_roles", "users:verify", "users:suspend"]), async (c) => {
    const q = (c.req.query("q") ?? "").trim().toLowerCase();
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "25", 10) || 25, 1), 100);
    const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

    let where = "";
    const binds: unknown[] = [];
    if (q.length > 0) {
      where = "WHERE username_lower LIKE ? ESCAPE '\\' OR LOWER(display_name) LIKE ? ESCAPE '\\'";
      const pat = `%${escapeLike(q)}%`;
      binds.push(pat, pat);
    }

    const [totalRes, rowsRes] = await Promise.all([
      c.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM users ${where}`).bind(...binds).first<{ cnt: number }>(),
      c.env.DB.prepare(`SELECT * FROM users ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`)
        .bind(...binds, limit + 1, offset)
        .all<UserRow>(),
    ]);

    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    const rolesMap = await resolveUsersRolesMap(
      c.env.DB,
      page.map((u) => u.id),
    );

    return c.json({
      users: page.map((u) => toPublicUser(u, undefined, { roles: rolesMap.get(u.id) ?? [] })),
      total: totalRes?.cnt ?? 0,
      hasMore,
      nextOffset: hasMore ? offset + page.length : null,
    });
  });

  app.put("/users/:id/roles", requireAuth, requireAnyPermission(["users:assign_roles"]), async (c) => {
    const authz = c.get("authz")!;
    const targetId = c.req.param("id") ?? "";
    const body: unknown = await c.req.json().catch(() => null);
    const parsed = assignUserRolesBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: "Invalid roleIds payload." }, 400);
    }

    const target = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const uniqueIds = Array.from(new Set(parsed.data.roleIds));
    let requestedRoles: Array<{ id: string; permissions_json: string }> = [];
    if (uniqueIds.length > 0) {
      const ph = uniqueIds.map(() => "?").join(", ");
      const rRes = await c.env.DB.prepare(`SELECT id, permissions_json FROM roles WHERE id IN (${ph})`)
        .bind(...uniqueIds)
        .all<{ id: string; permissions_json: string }>();
      requestedRoles = rRes.results;
    }

    const targetCurrentAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    const willBeAdmin = requestedRoles.some((r) => r.permissions_json.includes('"platform:admin"'));

    if (!authz.isAdmin && (willBeAdmin || targetCurrentAuthz?.isAdmin)) {
      return c.json({ error: "Only Platform Admins can assign or remove Platform Admin roles." }, 403);
    }
    if (targetCurrentAuthz?.isAdmin && !willBeAdmin && (await countActiveAdmins(c.env.DB)) <= 1) {
      return c.json({ error: "Cannot remove Platform Admin from the last active admin." }, 400);
    }

    const nowIso = new Date().toISOString();
    await c.env.DB.prepare("DELETE FROM user_roles WHERE user_id = ?").bind(targetId).run();
    for (const r of requestedRoles) {
      await c.env.DB.prepare("INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, ?)")
        .bind(targetId, r.id, nowIso)
        .run();
    }

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "user.assign_roles",
      targetType: "user",
      targetId,
      summary: `@${authz.username} updated roles for @${target.username}`,
    });

    const nextAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    return c.json({
      user: toPublicUser(target, undefined, {
        roles: nextAuthz?.roles ?? [],
        permissions: nextAuthz?.permissions ?? [],
      }),
    });
  });

  // Blue verification checkmark grant / revoke
  const handleVerify = async (c: Context<AppBindings>, verified: boolean) => {
    const authz = c.get("authz")!;
    const targetId = c.req.param("id") ?? "";
    const target = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      "UPDATE users SET is_verified = ?, verified_at = ?, updated_at = ? WHERE id = ?",
    )
      .bind(verified ? 1 : 0, verified ? nowIso : null, nowIso, targetId)
      .run();

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: verified ? "user.verify" : "user.unverify",
      targetType: "user",
      targetId,
      summary: `@${authz.username} ${verified ? "granted" : "revoked"} blue checkmark for @${target.username}`,
    });

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    const targetAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    return c.json({
      user: toPublicUser(updated ?? target, undefined, {
        roles: targetAuthz?.roles ?? [],
        permissions: targetAuthz?.permissions ?? [],
      }),
    });
  };

  app.post("/users/:id/verify", requireAuth, requireAnyPermission(["users:verify"]), (c) =>
    handleVerify(c, true),
  );
  app.delete("/users/:id/verify", requireAuth, requireAnyPermission(["users:verify"]), (c) =>
    handleVerify(c, false),
  );

  app.post("/users/:id/suspend", requireAuth, requireAnyPermission(["users:suspend"]), async (c) => {
    const authz = c.get("authz")!;
    const targetId = c.req.param("id") ?? "";
    if (targetId === authz.userId) {
      return c.json({ error: "You cannot suspend your own account." }, 400);
    }
    const target = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const targetAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    if (targetAuthz?.isAdmin && !authz.isAdmin) {
      return c.json({ error: "Only Platform Admins can suspend another Platform Admin." }, 403);
    }
    if (targetAuthz?.isAdmin && (await countActiveAdmins(c.env.DB)) <= 1) {
      return c.json({ error: "Cannot suspend the last active Platform Admin." }, 400);
    }

    const body: unknown = await c.req.json().catch(() => ({}));
    const parsed = suspendUserBodySchema.safeParse(body);
    const reason = parsed.success ? (parsed.data.reason ?? "") : "";
    const nowIso = new Date().toISOString();

    await Promise.all([
      c.env.DB.prepare(
        "UPDATE users SET suspended = 1, suspended_reason = ?, suspended_at = ?, updated_at = ? WHERE id = ?",
      )
        .bind(reason || null, nowIso, nowIso, targetId)
        .run(),
      c.env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(nowIso, targetId)
        .run(),
    ]);

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "user.suspend",
      targetType: "user",
      targetId,
      summary: `@${authz.username} suspended @${target.username}${reason ? `: ${reason}` : ""}`,
    });

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    return c.json({
      user: toPublicUser(updated ?? target, undefined, { roles: targetAuthz?.roles ?? [] }),
    });
  });

  app.delete("/users/:id/suspend", requireAuth, requireAnyPermission(["users:suspend"]), async (c) => {
    const authz = c.get("authz")!;
    const targetId = c.req.param("id") ?? "";
    const target = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    await c.env.DB.prepare(
      "UPDATE users SET suspended = 0, suspended_reason = NULL, suspended_at = NULL, updated_at = ? WHERE id = ?",
    )
      .bind(new Date().toISOString(), targetId)
      .run();

    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "user.unsuspend",
      targetType: "user",
      targetId,
      summary: `@${authz.username} unsuspended @${target.username}`,
    });

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(targetId)
      .first<UserRow>();
    const targetAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    return c.json({
      user: toPublicUser(updated ?? target, undefined, { roles: targetAuthz?.roles ?? [] }),
    });
  });

  app.delete("/users/:id", requireAuth, requireAnyPermission(["users:delete"]), async (c) => {
    const authz = c.get("authz")!;
    const targetId = c.req.param("id") ?? "";
    if (targetId === authz.userId) {
      return c.json({ error: "You cannot delete your own account from the Admin Console." }, 400);
    }
    const target = await c.env.DB.prepare("SELECT id, username FROM users WHERE id = ?")
      .bind(targetId)
      .first<{ id: string; username: string }>();
    if (target === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const targetAuthz = await resolveUserAuthorization(c.env.DB, targetId);
    if (targetAuthz?.isAdmin && !authz.isAdmin) {
      return c.json({ error: "Only Platform Admins can delete another Platform Admin." }, 403);
    }
    if (targetAuthz?.isAdmin && (await countActiveAdmins(c.env.DB)) <= 1) {
      return c.json({ error: "Cannot delete the last active Platform Admin." }, 400);
    }

    await c.env.DB.prepare("DELETE FROM users WHERE id = ?").bind(targetId).run();
    await recordAuditLog(c.env.DB, {
      actorId: authz.userId,
      actorUsername: authz.username,
      action: "user.delete",
      targetType: "user",
      targetId,
      summary: `@${authz.username} permanently deleted @${target.username}`,
    });
    return c.json({ ok: true });
  });

  app.get("/posts", requireAuth, requireAnyPermission(["posts:delete_any", "stats:read"]), async (c) => {
    const q = (c.req.query("q") ?? "").trim().toLowerCase();
    const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "25", 10) || 25, 1), 100);
    const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

    let where = "";
    const binds: unknown[] = [];
    if (q.length > 0) {
      where = "WHERE LOWER(p.content) LIKE ? ESCAPE '\\' OR u.username_lower LIKE ? ESCAPE '\\'";
      const pat = `%${escapeLike(q)}%`;
      binds.push(pat, pat);
    }

    const [totalRes, rowsRes] = await Promise.all([
      c.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM posts p INNER JOIN users u ON u.id = p.author_id ${where}`)
        .bind(...binds)
        .first<{ cnt: number }>(),
      c.env.DB.prepare(`${POST_JOIN_SELECT} ${where} ORDER BY p.created_at DESC LIMIT ? OFFSET ?`)
        .bind(...binds, limit + 1, offset)
        .all<PostJoinedRow>(),
    ]);

    const hasMore = rowsRes.results.length > limit;
    const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
    return c.json({
      posts: page.map((r) => toPublicPost(r)),
      total: totalRes?.cnt ?? 0,
      hasMore,
      nextOffset: hasMore ? offset + page.length : null,
    });
  });

  // Moderation Reports Queue
  app.get(
    "/reports",
    requireAuth,
    requireAnyPermission(["posts:delete_any", "comments:delete_any", "users:suspend", "stats:read"]),
    async (c) => {
      const status = c.req.query("status") ?? "open";
      const limit = Math.min(Math.max(Number.parseInt(c.req.query("limit") ?? "25", 10) || 25, 1), 100);
      const offset = Math.max(Number.parseInt(c.req.query("offset") ?? "0", 10) || 0, 0);

      let where = "";
      const binds: unknown[] = [];
      if (status === "open" || status === "resolved" || status === "dismissed") {
        where = "WHERE r.status = ?";
        binds.push(status);
      }

      const [totalRes, rowsRes] = await Promise.all([
        c.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM reports r ${where}`)
          .bind(...binds)
          .first<{ cnt: number }>(),
        c.env.DB.prepare(
          `SELECT r.id, r.target_type, r.target_id, r.target_author_id, r.reason, r.details,
                  r.status, r.resolution_note, r.resolved_by, r.resolved_at, r.created_at,
                  rep.id AS reporter_id, rep.username AS reporter_username, rep.display_name AS reporter_display_name,
                  ta.username AS target_author_username, ta.display_name AS target_author_display_name,
                  ta.suspended AS target_author_suspended,
                  res.username AS resolved_by_username,
                  p.content AS post_content,
                  cm.content AS comment_content,
                  cm.post_id AS comment_post_id
           FROM reports r
           INNER JOIN users rep ON rep.id = r.reporter_id
           LEFT JOIN users ta ON ta.id = r.target_author_id
           LEFT JOIN users res ON res.id = r.resolved_by
           LEFT JOIN posts p ON r.target_type = 'post' AND p.id = r.target_id
           LEFT JOIN comments cm ON r.target_type = 'comment' AND cm.id = r.target_id
           ${where}
           ORDER BY r.created_at DESC
           LIMIT ? OFFSET ?`,
        )
          .bind(...binds, limit + 1, offset)
          .all<{
            id: string;
            target_type: "post" | "comment" | "user";
            target_id: string;
            target_author_id: string | null;
            reason: string;
            details: string;
            status: "open" | "resolved" | "dismissed";
            resolution_note: string | null;
            resolved_by: string | null;
            resolved_at: string | null;
            created_at: string;
            reporter_id: string;
            reporter_username: string;
            reporter_display_name: string;
            target_author_username: string | null;
            target_author_display_name: string | null;
            target_author_suspended: number | null;
            resolved_by_username: string | null;
            post_content: string | null;
            comment_content: string | null;
            comment_post_id: string | null;
          }>(),
      ]);

      const hasMore = rowsRes.results.length > limit;
      const page = hasMore ? rowsRes.results.slice(0, limit) : rowsRes.results;
      return c.json({
        reports: page.map((r) => ({
          id: r.id,
          targetType: r.target_type,
          targetId: r.target_id,
          targetPostId: r.target_type === "post" ? r.target_id : (r.comment_post_id ?? null),
          targetAuthorId: r.target_author_id,
          targetAuthorUsername: r.target_author_username,
          targetAuthorDisplayName: r.target_author_display_name,
          targetAuthorSuspended: r.target_author_suspended === 1,
          targetSnippet:
            r.target_type === "post"
              ? r.post_content
              : r.target_type === "comment"
                ? r.comment_content
                : null,
          reporterId: r.reporter_id,
          reporterUsername: r.reporter_username,
          reporterDisplayName: r.reporter_display_name,
          reason: r.reason,
          details: r.details,
          status: r.status,
          resolutionNote: r.resolution_note,
          resolvedByUsername: r.resolved_by_username,
          resolvedAt: r.resolved_at,
          createdAt: r.created_at,
        })),
        total: totalRes?.cnt ?? 0,
        hasMore,
        nextOffset: hasMore ? offset + page.length : null,
      });
    },
  );

  app.patch(
    "/reports/:id",
    requireAuth,
    requireAnyPermission(["posts:delete_any", "comments:delete_any", "users:suspend"]),
    async (c) => {
      const authz = c.get("authz")!;
      const reportId = c.req.param("id") ?? "";
      const body: unknown = await c.req.json().catch(() => null);
      const parsed = resolveReportBodySchema.safeParse(body);
      if (!parsed.success) {
        return c.json(
          { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
          400,
        );
      }

      const report = await c.env.DB.prepare(
        "SELECT id, target_type, target_id, target_author_id, reason, status FROM reports WHERE id = ?",
      )
        .bind(reportId)
        .first<{
          id: string;
          target_type: "post" | "comment" | "user";
          target_id: string;
          target_author_id: string | null;
          reason: string;
          status: string;
        }>();
      if (report === null) {
        return c.json({ error: "Report not found." }, 404);
      }

      const { action, note } = parsed.data;
      const nowIso = new Date().toISOString();
      let nextStatus: "resolved" | "dismissed" = action === "dismiss" ? "dismissed" : "resolved";
      let summary = `@${authz.username} marked report ${reportId} (${report.target_type}) as ${nextStatus}`;

      if (action === "delete_target") {
        if (report.target_type === "post") {
          if (!authz.permissions.includes("posts:delete_any")) {
            return c.json({ error: "Missing posts:delete_any permission." }, 403);
          }
          const post = await c.env.DB.prepare("SELECT id, author_id FROM posts WHERE id = ?")
            .bind(report.target_id)
            .first<{ id: string; author_id: string }>();
          if (post !== null) {
            await c.env.DB.prepare("DELETE FROM posts WHERE id = ?").bind(post.id).run();
            await c.env.DB.prepare(
              "UPDATE users SET posts_count = MAX(0, posts_count - 1), pinned_post_id = CASE WHEN pinned_post_id = ? THEN NULL ELSE pinned_post_id END WHERE id = ?",
            )
              .bind(post.id, post.author_id)
              .run();
          }
          summary = `@${authz.username} deleted reported post ${report.target_id} (report ${reportId})`;
        } else if (report.target_type === "comment") {
          if (!authz.permissions.includes("comments:delete_any")) {
            return c.json({ error: "Missing comments:delete_any permission." }, 403);
          }
          const cm = await c.env.DB.prepare("SELECT id, post_id FROM comments WHERE id = ?")
            .bind(report.target_id)
            .first<{ id: string; post_id: string }>();
          if (cm !== null) {
            await c.env.DB.prepare("DELETE FROM comments WHERE id = ?").bind(cm.id).run();
            await c.env.DB.prepare("UPDATE posts SET comments_count = MAX(0, comments_count - 1) WHERE id = ?")
              .bind(cm.post_id)
              .run();
          }
          summary = `@${authz.username} deleted reported reply ${report.target_id} (report ${reportId})`;
        } else {
          return c.json({ error: "Use suspend_target for user account reports." }, 400);
        }
        nextStatus = "resolved";
      } else if (action === "suspend_target") {
        if (!authz.permissions.includes("users:suspend")) {
          return c.json({ error: "Missing users:suspend permission." }, 403);
        }
        const suspendUserId = report.target_author_id ?? (report.target_type === "user" ? report.target_id : null);
        if (!suspendUserId) {
          return c.json({ error: "No target account associated with this report." }, 400);
        }
        if (suspendUserId === authz.userId) {
          return c.json({ error: "You cannot suspend your own account." }, 400);
        }
        const targetAuthz = await resolveUserAuthorization(c.env.DB, suspendUserId);
        if (targetAuthz?.isAdmin && !authz.isAdmin) {
          return c.json({ error: "Only Platform Admins can suspend another Platform Admin." }, 403);
        }
        if (targetAuthz?.isAdmin && (await countActiveAdmins(c.env.DB)) <= 1) {
          return c.json({ error: "Cannot suspend the last active Platform Admin." }, 400);
        }
        const suspendReason = note || `Moderated via report (${report.reason})`;
        await Promise.all([
          c.env.DB.prepare(
            "UPDATE users SET suspended = 1, suspended_reason = ?, suspended_at = ?, updated_at = ? WHERE id = ?",
          )
            .bind(suspendReason, nowIso, nowIso, suspendUserId)
            .run(),
          c.env.DB.prepare(
            "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
          )
            .bind(nowIso, suspendUserId)
            .run(),
        ]);
        summary = `@${authz.username} suspended user ${suspendUserId} via report ${reportId}: ${suspendReason}`;
        nextStatus = "resolved";
      }

      await c.env.DB.prepare(
        `UPDATE reports SET status = ?, resolution_note = ?, resolved_by = ?, resolved_at = ?
         WHERE id = ?`,
      )
        .bind(nextStatus, note ?? null, authz.userId, nowIso, reportId)
        .run();

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: `report.${action}`,
        targetType: "report",
        targetId: reportId,
        summary,
      });

      return c.json({ ok: true, id: reportId, status: nextStatus });
    },
  );

  // Admin-curated Community Vichar of the Week
  app.get(
    "/featured-week",
    requireAuth,
    requireAnyPermission(["posts:delete_any", "stats:read"]),
    async (c) => {
      const setting = await c.env.DB.prepare(
        "SELECT value, updated_at FROM platform_settings WHERE key = 'featured_week_post_id'",
      ).first<{ value: string | null; updated_at: string }>();
      if (!setting?.value) {
        return c.json({ post: null, updatedAt: null });
      }
      const row = await c.env.DB.prepare(`${POST_JOIN_SELECT} WHERE p.id = ?`)
        .bind(setting.value)
        .first<PostJoinedRow>();
      return c.json({
        post: row !== null ? toPublicPost(row) : null,
        updatedAt: row !== null ? setting.updated_at : null,
      });
    },
  );

  app.put(
    "/featured-week",
    requireAuth,
    requireAnyPermission(["posts:delete_any"]),
    async (c) => {
      const authz = c.get("authz")!;
      const body: unknown = await c.req.json().catch(() => null);
      const parsed = setFeaturedWeekBodySchema.safeParse(body);
      if (!parsed.success) {
        return c.json(
          { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
          400,
        );
      }

      const row = await c.env.DB.prepare(`${POST_JOIN_SELECT} WHERE p.id = ?`)
        .bind(parsed.data.postId)
        .first<PostJoinedRow>();
      if (row === null) {
        return c.json({ error: "Post not found." }, 404);
      }

      const nowIso = new Date().toISOString();
      await c.env.DB.prepare(
        "INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('featured_week_post_id', ?, ?)",
      )
        .bind(row.id, nowIso)
        .run();

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "platform.feature_week",
        targetType: "post",
        targetId: row.id,
        summary: `@${authz.username} featured @${row.author_username}'s post as Vichar of the Week`,
      });

      return c.json({ post: toPublicPost(row), updatedAt: nowIso });
    },
  );

  app.delete(
    "/featured-week",
    requireAuth,
    requireAnyPermission(["posts:delete_any"]),
    async (c) => {
      const authz = c.get("authz")!;
      await c.env.DB.prepare("DELETE FROM platform_settings WHERE key = 'featured_week_post_id'").run();
      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "platform.clear_feature_week",
        targetType: "platform",
        targetId: null,
        summary: `@${authz.username} cleared the curated Vichar of the Week`,
      });
      return c.json({ ok: true });
    },
  );

  // Graphical Platform Metrics + Google Analytics 4 (GA4) Dashboard API
  app.get("/analytics", requireAuth, requireAnyPermission(["stats:read"]), async (c) => {
    const rawDays = Number.parseInt(c.req.query("days") ?? "7", 10);
    const rangeDays = rawDays === 30 ? 30 : rawDays === 14 ? 14 : 7;

    const now = new Date();
    const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const periodStart = new Date(todayUtc.getTime() - (rangeDays - 1) * 86_400_000);
    const prevStart = new Date(periodStart.getTime() - rangeDays * 86_400_000);
    const periodStartIso = periodStart.toISOString();
    const prevStartIso = prevStart.toISOString();
    const realtimeCutoffIso = new Date(Date.now() - 30 * 60_000).toISOString();

    const [
      gaSettingRow,
      ga4Report,
      postsDaily,
      commentsDaily,
      likesDaily,
      repostsDaily,
      usersDaily,
      prevCounts,
      eventsDaily,
      prevEvents,
      eventsSources,
      eventsPages,
      eventsCountries,
      userCountries,
      realtimeEdge,
    ] = await Promise.all([
      c.env.DB.prepare("SELECT value FROM platform_settings WHERE key = 'ga4_measurement_id'").first<{
        value: string | null;
      }>(),
      fetchGa4AnalyticsReport(c.env, rangeDays),
      c.env.DB.prepare(
        "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt FROM posts WHERE created_at >= ? GROUP BY day",
      )
        .bind(periodStartIso)
        .all<{ day: string; cnt: number }>(),
      c.env.DB.prepare(
        "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt FROM comments WHERE created_at >= ? GROUP BY day",
      )
        .bind(periodStartIso)
        .all<{ day: string; cnt: number }>(),
      c.env.DB.prepare(
        "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt FROM likes WHERE created_at >= ? GROUP BY day",
      )
        .bind(periodStartIso)
        .all<{ day: string; cnt: number }>(),
      c.env.DB.prepare(
        "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt FROM shares WHERE created_at >= ? GROUP BY day",
      )
        .bind(periodStartIso)
        .all<{ day: string; cnt: number }>(),
      c.env.DB.prepare(
        "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt FROM users WHERE created_at >= ? GROUP BY day",
      )
        .bind(periodStartIso)
        .all<{ day: string; cnt: number }>(),
      Promise.all([
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM posts WHERE created_at >= ? AND created_at < ?")
          .bind(prevStartIso, periodStartIso)
          .first<{ cnt: number }>(),
        c.env.DB.prepare(
          "SELECT COUNT(*) AS cnt FROM comments WHERE created_at >= ? AND created_at < ?",
        )
          .bind(prevStartIso, periodStartIso)
          .first<{ cnt: number }>(),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM likes WHERE created_at >= ? AND created_at < ?")
          .bind(prevStartIso, periodStartIso)
          .first<{ cnt: number }>(),
        c.env.DB.prepare(
          "SELECT COUNT(*) AS cnt FROM shares WHERE created_at >= ? AND created_at < ?",
        )
          .bind(prevStartIso, periodStartIso)
          .first<{ cnt: number }>(),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users WHERE created_at >= ? AND created_at < ?")
          .bind(prevStartIso, periodStartIso)
          .first<{ cnt: number }>(),
      ]),
      c.env.DB.prepare(
        `SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS views, COUNT(DISTINCT session_id) AS visitors
         FROM analytics_events WHERE created_at >= ? GROUP BY day`,
      )
        .bind(periodStartIso)
        .all<{ day: string; views: number; visitors: number }>()
        .catch(() => ({ results: [] as { day: string; views: number; visitors: number }[] })),
      c.env.DB.prepare(
        `SELECT COUNT(*) AS views, COUNT(DISTINCT session_id) AS visitors
         FROM analytics_events WHERE created_at >= ? AND created_at < ?`,
      )
        .bind(prevStartIso, periodStartIso)
        .first<{ views: number; visitors: number }>()
        .catch(() => null),
      c.env.DB.prepare(
        `SELECT source, COUNT(*) AS cnt FROM analytics_events WHERE created_at >= ? GROUP BY source ORDER BY cnt DESC`,
      )
        .bind(periodStartIso)
        .all<{ source: string; cnt: number }>()
        .catch(() => ({ results: [] as { source: string; cnt: number }[] })),
      c.env.DB.prepare(
        `SELECT path, COUNT(*) AS views, COUNT(DISTINCT session_id) AS visitors
         FROM analytics_events WHERE created_at >= ? GROUP BY path ORDER BY views DESC LIMIT 8`,
      )
        .bind(periodStartIso)
        .all<{ path: string; views: number; visitors: number }>()
        .catch(() => ({ results: [] as { path: string; views: number; visitors: number }[] })),
      c.env.DB.prepare(
        `SELECT COALESCE(NULLIF(country, ''), 'Unknown') AS country, COUNT(DISTINCT session_id) AS users, COUNT(*) AS views
         FROM analytics_events WHERE created_at >= ? GROUP BY country ORDER BY users DESC LIMIT 6`,
      )
        .bind(periodStartIso)
        .all<{ country: string; users: number; views: number }>()
        .catch(() => ({ results: [] as { country: string; users: number; views: number }[] })),
      c.env.DB.prepare(
        `SELECT COALESCE(NULLIF(country, ''), 'Unknown') AS country, COUNT(*) AS users
         FROM users GROUP BY country ORDER BY users DESC LIMIT 6`,
      ).all<{ country: string; users: number }>(),
      c.env.DB.prepare(
        `SELECT COUNT(DISTINCT session_id) AS cnt FROM analytics_events WHERE created_at >= ?`,
      )
        .bind(realtimeCutoffIso)
        .first<{ cnt: number }>()
        .catch(() => null),
    ]);

    const toDayMap = (rows: { day: string; cnt: number }[]) => {
      const m = new Map<string, number>();
      for (const r of rows) m.set(r.day, r.cnt);
      return m;
    };

    const postsMap = toDayMap(postsDaily.results);
    const commentsMap = toDayMap(commentsDaily.results);
    const likesMap = toDayMap(likesDaily.results);
    const repostsMap = toDayMap(repostsDaily.results);
    const usersMap = toDayMap(usersDaily.results);

    const edgeTrafficMap = new Map<string, { views: number; visitors: number }>();
    for (const r of eventsDaily.results) {
      edgeTrafficMap.set(r.day, { views: r.views, visitors: r.visitors });
    }
    const gaDailyMap = new Map<string, { views: number; visitors: number }>();
    for (const r of ga4Report.daily) {
      gaDailyMap.set(r.date, { views: r.pageViews, visitors: r.activeUsers });
    }

    const monthNames = [
      "Jan",
      "Feb",
      "Mar",
      "Apr",
      "May",
      "Jun",
      "Jul",
      "Aug",
      "Sep",
      "Oct",
      "Nov",
      "Dec",
    ];

    const activitySeries: {
      date: string;
      label: string;
      posts: number;
      comments: number;
      engagements: number;
      newUsers: number;
      pageViews: number;
      visitors: number;
    }[] = [];

    let periodPosts = 0;
    let periodComments = 0;
    let periodEngagements = 0;
    let periodNewUsers = 0;
    let edgePeriodViews = 0;
    let edgePeriodVisitors = 0;

    for (let i = 0; i < rangeDays; i += 1) {
      const d = new Date(periodStart.getTime() + i * 86_400_000);
      const isoDay = d.toISOString().slice(0, 10);
      const label = `${monthNames[d.getUTCMonth()] ?? ""} ${String(d.getUTCDate())}`;
      const pCount = postsMap.get(isoDay) ?? 0;
      const cCount = commentsMap.get(isoDay) ?? 0;
      const lCount = likesMap.get(isoDay) ?? 0;
      const rCount = repostsMap.get(isoDay) ?? 0;
      const uCount = usersMap.get(isoDay) ?? 0;
      const engCount = cCount + lCount + rCount;

      const traffic = ga4Report.connected
        ? (gaDailyMap.get(isoDay) ?? { views: 0, visitors: 0 })
        : (edgeTrafficMap.get(isoDay) ?? { views: 0, visitors: 0 });

      periodPosts += pCount;
      periodComments += cCount;
      periodEngagements += engCount;
      periodNewUsers += uCount;
      edgePeriodViews += traffic.views;
      edgePeriodVisitors += traffic.visitors;

      activitySeries.push({
        date: isoDay,
        label,
        posts: pCount,
        comments: cCount,
        engagements: engCount,
        newUsers: uCount,
        pageViews: traffic.views,
        visitors: traffic.visitors,
      });
    }

    const calcDeltaPct = (curr: number, prev: number): number => {
      if (prev <= 0) {
        return curr > 0 ? 100 : 0;
      }
      return Math.round(((curr - prev) / prev) * 100);
    };

    const [prevPosts, prevComments, prevLikes, prevReposts, prevUsers] = prevCounts;
    const prevPostsCnt = prevPosts?.cnt ?? 0;
    const prevEngagementsCnt =
      (prevComments?.cnt ?? 0) + (prevLikes?.cnt ?? 0) + (prevReposts?.cnt ?? 0);
    const prevUsersCnt = prevUsers?.cnt ?? 0;

    const activeVisitors = ga4Report.connected ? ga4Report.activeUsers : edgePeriodVisitors;
    const prevVisitors = ga4Report.connected
      ? ga4Report.previousActiveUsers
      : (prevEvents?.visitors ?? 0);
    const totalPageViews = ga4Report.connected ? ga4Report.pageViews : edgePeriodViews;
    const prevPageViews = ga4Report.connected
      ? ga4Report.previousPageViews
      : (prevEvents?.views ?? 0);

    const palette = ["#fe7096", "#38bdf8", "#2dd4bf", "#b66dff", "#f59e0b"];
    const rawSources: { source: string; count: number }[] = ga4Report.connected
      ? ga4Report.sources.map((s) => ({ source: s.source, count: s.sessions }))
      : eventsSources.results.map((s) => ({ source: s.source, count: s.cnt }));

    const sourceTotal = rawSources.reduce((acc, s) => acc + s.count, 0);
    const trafficSources = rawSources.map((s, idx) => ({
      source: s.source,
      count: s.count,
      percentage: sourceTotal > 0 ? Math.round((s.count / sourceTotal) * 100) : 0,
      color: palette[idx % palette.length] ?? "#b66dff",
    }));

    const topPages = ga4Report.connected
      ? ga4Report.topPages.map((p) => ({ path: p.path, views: p.views, visitors: p.users }))
      : eventsPages.results.map((p) => ({ path: p.path, views: p.views, visitors: p.visitors }));

    const countryRows = ga4Report.connected
      ? ga4Report.topCountries.map((row) => ({ country: row.country, users: row.users }))
      : eventsCountries.results.length > 0
        ? eventsCountries.results.map((row) => ({ country: row.country, users: row.users }))
        : userCountries.results.map((row) => ({ country: row.country, users: row.users }));

    const countryTotal = countryRows.reduce((acc, r) => acc + r.users, 0);
    const topCountries = countryRows.map((r) => ({
      country: r.country,
      users: r.users,
      sharePct: countryTotal > 0 ? Math.round((r.users / countryTotal) * 100) : 0,
    }));

    const measurementId = (gaSettingRow?.value ?? c.env.GA4_MEASUREMENT_ID ?? "").trim() || null;

    return c.json({
      rangeDays,
      kpis: {
        postsPeriod: periodPosts,
        postsDeltaPct: calcDeltaPct(periodPosts, prevPostsCnt),
        engagementsPeriod: periodEngagements,
        engagementsDeltaPct: calcDeltaPct(periodEngagements, prevEngagementsCnt),
        commentsPeriod: periodComments,
        newUsersPeriod: periodNewUsers,
        newUsersDeltaPct: calcDeltaPct(periodNewUsers, prevUsersCnt),
        visitorsPeriod: activeVisitors,
        visitorsDeltaPct: calcDeltaPct(activeVisitors, prevVisitors),
        pageViewsPeriod: totalPageViews,
        pageViewsDeltaPct: calcDeltaPct(totalPageViews, prevPageViews),
        realtimeUsers: ga4Report.connected
          ? (ga4Report.realtimeUsers ?? 0)
          : (realtimeEdge?.cnt ?? 0),
      },
      activitySeries,
      trafficSources,
      topPages,
      topCountries,
      ga4: {
        measurementId,
        dataApiConfigured: ga4Report.configured,
        dataApiConnected: ga4Report.connected,
        ...(ga4Report.error ? { error: ga4Report.error } : {}),
        sessions: ga4Report.sessions,
        engagementRate: ga4Report.engagementRate,
      },
    });
  });

  app.put(
    "/analytics/config",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const body = (await c.req.json().catch(() => null)) as { measurementId?: unknown } | null;
      const raw = typeof body?.measurementId === "string" ? body.measurementId.trim() : "";

      if (raw.length > 0 && !/^G-[A-Z0-9]{6,14}$/i.test(raw)) {
        return c.json(
          { error: "Invalid GA4 Measurement ID. Expected format like G-XXXXXXXXXX." },
          400,
        );
      }

      const normalized = raw.length > 0 ? raw.toUpperCase() : null;
      const nowIso = new Date().toISOString();

      if (normalized === null) {
        await c.env.DB.prepare(
          "DELETE FROM platform_settings WHERE key = 'ga4_measurement_id'",
        ).run();
      } else {
        await c.env.DB.prepare(
          "INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('ga4_measurement_id', ?, ?)",
        )
          .bind(normalized, nowIso)
          .run();
      }

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "platform.analytics_config",
        targetType: "platform",
        targetId: null,
        summary:
          normalized !== null
            ? `@${authz.username} configured GA4 Measurement ID ${normalized}`
            : `@${authz.username} cleared GA4 Measurement ID`,
      });

      return c.json({ ok: true, measurementId: normalized, updatedAt: nowIso });
    },
  );

  // Invite-Only Settings, Scoped Launch Codes & Waitlist Management
  app.get("/invites", requireAuth, requireAnyPermission(["stats:read"]), async (c) => {
    const waitlistFilter = c.req.query("status") ?? "pending";
    const allowedStatuses = new Set(["pending", "approved", "dismissed", "all"]);
    const statusFilter = allowedStatuses.has(waitlistFilter) ? waitlistFilter : "pending";

    const [settings, codeRows, waitlistRows, counts] = await Promise.all([
      loadInviteSettings(c.env.DB),
      c.env.DB.prepare(
        `SELECT ic.*, u.username AS creator_username
         FROM invite_codes ic
         LEFT JOIN users u ON u.id = ic.creator_user_id
         ORDER BY ic.created_at DESC
         LIMIT 80`,
      )
        .all<InviteCodeRow & { creator_username: string | null }>()
        .catch(() => ({ results: [] as (InviteCodeRow & { creator_username: string | null })[] })),
      (statusFilter === "all"
        ? c.env.DB.prepare("SELECT * FROM waitlist_entries ORDER BY created_at DESC LIMIT 80").all<{
            id: string;
            email: string;
            note: string | null;
            country: string | null;
            status: "pending" | "approved" | "dismissed";
            invite_code: string | null;
            reviewed_by: string | null;
            created_at: string;
            updated_at: string;
          }>()
        : c.env.DB.prepare(
            "SELECT * FROM waitlist_entries WHERE status = ? ORDER BY created_at DESC LIMIT 80",
          )
            .bind(statusFilter)
            .all<{
              id: string;
              email: string;
              note: string | null;
              country: string | null;
              status: "pending" | "approved" | "dismissed";
              invite_code: string | null;
              reviewed_by: string | null;
              created_at: string;
              updated_at: string;
            }>()
      ).catch(() => ({ results: [] })),
      Promise.all([
        c.env.DB.prepare(
          "SELECT COUNT(*) AS cnt FROM invite_codes WHERE revoked = 0 AND used_count < max_uses",
        )
          .first<{ cnt: number }>()
          .catch(() => null),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM invite_redemptions")
          .first<{ cnt: number }>()
          .catch(() => null),
        c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM waitlist_entries WHERE status = 'pending'")
          .first<{ cnt: number }>()
          .catch(() => null),
      ]),
    ]);

    return c.json({
      settings,
      counts: {
        activeCodes: counts[0]?.cnt ?? 0,
        totalRedemptions: counts[1]?.cnt ?? 0,
        pendingWaitlist: counts[2]?.cnt ?? 0,
      },
      codes: codeRows.results.map((r) => ({
        code: r.code,
        creatorUsername: r.creator_username ?? (r.is_admin_code === 1 ? "Admin" : null),
        isAdminCode: r.is_admin_code === 1,
        maxUses: r.max_uses,
        usedCount: r.used_count,
        targetEmail: r.target_email,
        note: r.note,
        revoked: r.revoked === 1,
        expiresAt: r.expires_at,
        createdAt: r.created_at,
        lastUsedAt: r.last_used_at,
      })),
      waitlist: waitlistRows.results.map((w) => ({
        id: w.id,
        email: w.email,
        note: w.note,
        country: w.country,
        status: w.status,
        inviteCode: w.invite_code,
        reviewedBy: w.reviewed_by,
        createdAt: w.created_at,
        updatedAt: w.updated_at,
      })),
    });
  });

  app.put(
    "/invites/settings",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const body = (await c.req.json().catch(() => null)) as {
        inviteOnlyEnabled?: unknown;
        regularPerDay?: unknown;
        verifiedPerDay?: unknown;
      } | null;

      const current = await loadInviteSettings(c.env.DB);
      const nextEnabled =
        typeof body?.inviteOnlyEnabled === "boolean"
          ? body.inviteOnlyEnabled
          : current.inviteOnlyEnabled;
      const rawRegular =
        typeof body?.regularPerDay === "number" ? Math.floor(body.regularPerDay) : current.regularPerDay;
      const rawVerified =
        typeof body?.verifiedPerDay === "number" ? Math.floor(body.verifiedPerDay) : current.verifiedPerDay;

      if (!Number.isInteger(rawRegular) || rawRegular < 0 || rawRegular > 100) {
        return c.json({ error: "Regular member daily invites must be between 0 and 100." }, 400);
      }
      if (!Number.isInteger(rawVerified) || rawVerified < 0 || rawVerified > 200) {
        return c.json({ error: "Verified member daily invites must be between 0 and 200." }, 400);
      }

      const nowIso = new Date().toISOString();
      await Promise.all([
        c.env.DB.prepare(
          "INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('invite_only_enabled', ?, ?)",
        )
          .bind(nextEnabled ? "1" : "0", nowIso)
          .run(),
        c.env.DB.prepare(
          "INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('invites_per_day_regular', ?, ?)",
        )
          .bind(String(rawRegular), nowIso)
          .run(),
        c.env.DB.prepare(
          "INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('invites_per_day_verified', ?, ?)",
        )
          .bind(String(rawVerified), nowIso)
          .run(),
      ]);

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "platform.invite_settings",
        targetType: "platform",
        targetId: null,
        summary: `@${authz.username} updated invite settings (inviteOnly=${String(nextEnabled)}, regular=${String(rawRegular)}/day, verified=${String(rawVerified)}/day)`,
      });

      return c.json({
        ok: true,
        settings: {
          inviteOnlyEnabled: nextEnabled,
          regularPerDay: rawRegular,
          verifiedPerDay: rawVerified,
        },
      });
    },
  );

  app.post(
    "/invites/codes",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const body = (await c.req.json().catch(() => null)) as {
        code?: unknown;
        maxUses?: unknown;
        note?: unknown;
        expiresInDays?: unknown;
      } | null;

      const customCode =
        typeof body?.code === "string" && body.code.trim().length > 0
          ? normalizeInviteCode(body.code)
          : "";
      if (customCode.length > 0 && customCode.length < 4) {
        return c.json({ error: "Custom invite code must be at least 4 characters (A-Z, 0-9, -, _)." }, 400);
      }

      const maxUses =
        typeof body?.maxUses === "number" && Number.isFinite(body.maxUses)
          ? Math.min(1000, Math.max(1, Math.floor(body.maxUses)))
          : 1;
      const note =
        typeof body?.note === "string" && body.note.trim().length > 0
          ? body.note.trim().slice(0, 140)
          : null;
      const expiresInDays =
        typeof body?.expiresInDays === "number" && Number.isFinite(body.expiresInDays) && body.expiresInDays > 0
          ? Math.min(365, Math.floor(body.expiresInDays))
          : null;

      const code = customCode || generateInviteCode("VCHARR");
      const existing = await c.env.DB.prepare("SELECT code FROM invite_codes WHERE code = ?")
        .bind(code)
        .first();
      if (existing !== null) {
        return c.json({ error: `Invite code "${code}" already exists.` }, 409);
      }

      const now = new Date();
      const nowIso = now.toISOString();
      const expiresAt =
        expiresInDays !== null ? new Date(now.getTime() + expiresInDays * 86_400_000).toISOString() : null;

      await c.env.DB.prepare(
        `INSERT INTO invite_codes (code, creator_user_id, is_admin_code, max_uses, used_count, note, revoked, expires_at, created_at)
         VALUES (?, ?, 1, ?, 0, ?, 0, ?, ?)`,
      )
        .bind(code, authz.userId, maxUses, note, expiresAt, nowIso)
        .run();

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "invites.create_code",
        targetType: "platform",
        targetId: code,
        summary: `@${authz.username} created invite code ${code} (${String(maxUses)} max uses)`,
      });

      return c.json(
        {
          code: {
            code,
            creatorUsername: authz.username,
            isAdminCode: true,
            maxUses,
            usedCount: 0,
            targetEmail: null,
            note,
            revoked: false,
            expiresAt,
            createdAt: nowIso,
            lastUsedAt: null,
          },
        },
        201,
      );
    },
  );

  app.delete(
    "/invites/codes/:code",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const code = normalizeInviteCode(c.req.param("code"));
      const res = await c.env.DB.prepare("UPDATE invite_codes SET revoked = 1 WHERE code = ?")
        .bind(code)
        .run();
      if ((res.meta.changes ?? 0) === 0) {
        return c.json({ error: "Invite code not found." }, 404);
      }
      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "invites.revoke_code",
        targetType: "platform",
        targetId: code,
        summary: `@${authz.username} revoked invite code ${code}`,
      });
      return c.json({ ok: true, code });
    },
  );

  app.post(
    "/invites/waitlist/:id/approve",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const entryId = c.req.param("id") ?? "";
      const entry = await c.env.DB.prepare("SELECT * FROM waitlist_entries WHERE id = ?")
        .bind(entryId)
        .first<{
          id: string;
          email: string;
          status: string;
          invite_code: string | null;
        }>();
      if (entry === null) {
        return c.json({ error: "Waitlist entry not found." }, 404);
      }

      const nowIso = new Date().toISOString();
      const code = entry.invite_code ?? generateInviteCode("VCHARR");

      if (!entry.invite_code) {
        await c.env.DB.prepare(
          `INSERT INTO invite_codes (code, creator_user_id, is_admin_code, max_uses, used_count, target_email, note, revoked, created_at)
           VALUES (?, ?, 1, 1, 0, ?, ?, 0, ?)`,
        )
          .bind(code, authz.userId, entry.email, `Waitlist approval for ${entry.email}`, nowIso)
          .run();
      }

      await c.env.DB.prepare(
        "UPDATE waitlist_entries SET status = 'approved', invite_code = ?, reviewed_by = ?, updated_at = ? WHERE id = ?",
      )
        .bind(code, authz.username, nowIso, entry.id)
        .run();

      const inviteUrl = `https://open-vichar.pages.dev/register?invite=${encodeURIComponent(code)}`;
      let emailDelivered = false;
      let emailError: string | undefined;
      try {
        const res = await sendTransactionalEmail(c.env, {
          to: entry.email,
          subject: "Your Vcharr invite code is ready",
          text: `Welcome to Vcharr! Your personal single-use invite code is ${code}. Join here: ${inviteUrl}`,
          html: buildInviteEmailHtml({ code, inviteUrl }),
        });
        emailDelivered = res.delivered;
      } catch (err: unknown) {
        emailError = err instanceof Error ? err.message : "Email delivery failed.";
      }

      await recordAuditLog(c.env.DB, {
        actorId: authz.userId,
        actorUsername: authz.username,
        action: "waitlist.approve",
        targetType: "platform",
        targetId: entry.id,
        summary: `@${authz.username} approved waitlist applicant ${entry.email} with code ${code}`,
      });

      return c.json({
        ok: true,
        id: entry.id,
        code,
        inviteUrl,
        emailDelivered,
        ...(emailError ? { emailError } : {}),
      });
    },
  );

  app.delete(
    "/invites/waitlist/:id",
    requireAuth,
    requireAnyPermission(["platform:admin"]),
    async (c) => {
      const authz = c.get("authz")!;
      const entryId = c.req.param("id") ?? "";
      const res = await c.env.DB.prepare(
        "UPDATE waitlist_entries SET status = 'dismissed', reviewed_by = ?, updated_at = ? WHERE id = ?",
      )
        .bind(authz.username, new Date().toISOString(), entryId)
        .run();
      if ((res.meta.changes ?? 0) === 0) {
        return c.json({ error: "Waitlist entry not found." }, 404);
      }
      return c.json({ ok: true, id: entryId });
    },
  );

  return app;
}
