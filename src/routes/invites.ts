import { Hono } from "hono";
import { enforceRateLimit, requireAuth } from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { detectCountryFromRequest } from "../security/geo.js";
import {
  countUserInvitesMintedToday,
  generateInviteCode,
  loadInviteSettings,
  normalizeInviteCode,
  validateInviteCode,
  type InviteCodeRow,
} from "../security/invites.js";
import { emailSchema, sanitizePlainText } from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Registers public invite status/validation/waitlist routes and member daily invite management routes. */
export function createInviteRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/status", async (c) => {
    const settings = await loadInviteSettings(c.env.DB);
    return c.json(settings);
  });

  app.get("/validate", async (c) => {
    if (!(await enforceRateLimit(c, "invites:validate", 30, 60))) {
      return c.json({ error: "Too many code checks. Please wait a minute." }, 429);
    }
    const rawCode = c.req.query("code") ?? "";
    const result = await validateInviteCode(c.env.DB, rawCode);
    if (!result.valid || result.row === undefined) {
      return c.json({ valid: false, error: result.error ?? "Invalid invite code." });
    }
    return c.json({
      valid: true,
      code: result.code,
      inviterUsername: result.inviterUsername ?? null,
      remainingUses: Math.max(0, result.row.max_uses - result.row.used_count),
    });
  });

  app.post("/waitlist", async (c) => {
    if (!(await enforceRateLimit(c, "invites:waitlist", 5, 3600))) {
      return c.json({ error: "Too many waitlist requests. Please try again later." }, 429);
    }

    const body = (await c.req.json().catch(() => null)) as {
      email?: unknown;
      note?: unknown;
    } | null;

    const parsedEmail = emailSchema.safeParse(body?.email);
    if (!parsedEmail.success) {
      return c.json({ error: "Please enter a valid email address." }, 400);
    }

    const email = parsedEmail.data;
    const note =
      typeof body?.note === "string" ? sanitizePlainText(body.note).slice(0, 280) || null : null;
    const country = detectCountryFromRequest(c.req.raw);
    const nowIso = new Date().toISOString();

    const existing = await c.env.DB.prepare(
      "SELECT id, status, invite_code FROM waitlist_entries WHERE email_lower = ?",
    )
      .bind(email)
      .first<{ id: string; status: string; invite_code: string | null }>();

    if (existing !== null) {
      if (existing.status === "approved" && existing.invite_code) {
        return c.json({
          ok: true,
          alreadyListed: true,
          message: "Your waitlist request was already approved—check your inbox for your Vcharr invite code!",
        });
      }
      if (note !== null) {
        await c.env.DB.prepare("UPDATE waitlist_entries SET note = ?, updated_at = ? WHERE id = ?")
          .bind(note, nowIso, existing.id)
          .run();
      }
      return c.json({
        ok: true,
        alreadyListed: true,
        message: "You are already on the Vcharr waitlist! We will email you as soon as an invite opens up.",
      });
    }

    await c.env.DB.prepare(
      `INSERT INTO waitlist_entries (id, email, email_lower, note, country, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`,
    )
      .bind(generateId(), email, email, note, country, nowIso, nowIso)
      .run();

    return c.json(
      {
        ok: true,
        alreadyListed: false,
        message: "You're on the Vcharr waitlist! Watch your inbox for your invite link.",
      },
      201,
    );
  });

  // Member's personal invite quota and minted codes
  app.get("/me", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const [settings, mintedToday, codeRows] = await Promise.all([
      loadInviteSettings(c.env.DB),
      countUserInvitesMintedToday(c.env.DB, authUser.id),
      c.env.DB.prepare(
        `SELECT ic.*,
                (SELECT u.username FROM invite_redemptions ir
                 INNER JOIN users u ON u.id = ir.redeemed_by_user_id
                 WHERE ir.code = ic.code ORDER BY ir.created_at DESC LIMIT 1) AS redeemed_by_username
         FROM invite_codes ic
         WHERE ic.creator_user_id = ? AND ic.is_admin_code = 0
         ORDER BY ic.created_at DESC
         LIMIT 50`,
      )
        .bind(authUser.id)
        .all<InviteCodeRow & { redeemed_by_username: string | null }>(),
    ]);

    const dailyLimit = authUser.isVerified ? settings.verifiedPerDay : settings.regularPerDay;
    const remainingToday = Math.max(0, dailyLimit - mintedToday);

    return c.json({
      inviteOnlyEnabled: settings.inviteOnlyEnabled,
      isVerified: authUser.isVerified === true,
      dailyLimit,
      regularPerDay: settings.regularPerDay,
      verifiedPerDay: settings.verifiedPerDay,
      mintedToday,
      remainingToday,
      codes: codeRows.results.map((r) => ({
        code: r.code,
        maxUses: r.max_uses,
        usedCount: r.used_count,
        revoked: r.revoked === 1,
        redeemedByUsername: r.redeemed_by_username ?? null,
        createdAt: r.created_at,
        lastUsedAt: r.last_used_at,
      })),
    });
  });

  app.post("/me", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const [settings, mintedToday] = await Promise.all([
      loadInviteSettings(c.env.DB),
      countUserInvitesMintedToday(c.env.DB, authUser.id),
    ]);

    const dailyLimit = authUser.isVerified ? settings.verifiedPerDay : settings.regularPerDay;
    if (dailyLimit <= 0) {
      return c.json(
        { error: "Member invite creation is currently paused by platform administrators." },
        403,
      );
    }
    if (mintedToday >= dailyLimit) {
      const msg = authUser.isVerified
        ? `Daily invite limit reached (${String(dailyLimit)}/day). Try again tomorrow.`
        : `Daily invite limit reached (${String(dailyLimit)}/day for regular accounts; verified accounts get ${String(settings.verifiedPerDay)}/day). Try again tomorrow.`;
      return c.json({ error: msg }, 429);
    }

    const nowIso = new Date().toISOString();
    let code = generateInviteCode("VCHARR");
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const collision = await c.env.DB.prepare("SELECT code FROM invite_codes WHERE code = ?")
        .bind(code)
        .first();
      if (collision === null) break;
      code = generateInviteCode("VCHARR");
    }

    await c.env.DB.prepare(
      `INSERT INTO invite_codes (code, creator_user_id, is_admin_code, max_uses, used_count, revoked, created_at)
       VALUES (?, ?, 0, 1, 0, 0, ?)`,
    )
      .bind(code, authUser.id, nowIso)
      .run();

    return c.json(
      {
        invite: {
          code,
          maxUses: 1,
          usedCount: 0,
          revoked: false,
          redeemedByUsername: null,
          createdAt: nowIso,
          lastUsedAt: null,
        },
        mintedToday: mintedToday + 1,
        dailyLimit,
        remainingToday: Math.max(0, dailyLimit - (mintedToday + 1)),
      },
      201,
    );
  });

  app.delete("/me/:code", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const code = normalizeInviteCode(c.req.param("code"));
    const res = await c.env.DB.prepare(
      `UPDATE invite_codes SET revoked = 1
       WHERE code = ? AND creator_user_id = ? AND is_admin_code = 0 AND used_count = 0`,
    )
      .bind(code, authUser.id)
      .run();
    if ((res.meta.changes ?? 0) === 0) {
      return c.json({ error: "Unused invite code not found." }, 404);
    }
    return c.json({ ok: true, code });
  });

  return app;
}
