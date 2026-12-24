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
import { ALL_PERMISSIONS, PERMISSION_CATALOG, type Permission } from "../security/permissions.js";
import {
  assignUserRolesBodySchema,
  createRoleBodySchema,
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
    const [users, posts, comments, likes, reposts, roles, suspended, logs] = await Promise.all([
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM posts").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM comments").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM likes").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM shares").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM roles").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT COUNT(*) AS cnt FROM users WHERE suspended = 1").first<{ cnt: number }>(),
      c.env.DB.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 30").all<{
        id: string;
        actor_id: string;
        actor_username: string;
        action: string;
        target_type: "role" | "user" | "post" | "comment" | "platform";
        target_id: string | null;
        summary: string;
        created_at: string;
      }>(),
    ]);

    return c.json({
      stats: {
        usersCount: users?.cnt ?? 0,
        postsCount: posts?.cnt ?? 0,
        commentsCount: comments?.cnt ?? 0,
        likesCount: likes?.cnt ?? 0,
        repostsCount: reposts?.cnt ?? 0,
        rolesCount: roles?.cnt ?? 0,
        suspendedUsersCount: suspended?.cnt ?? 0,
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

  return app;
}
