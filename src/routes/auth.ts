import { Hono } from "hono";
import type { Context } from "hono";
import { toPublicUser, type UserRow } from "../db/queries.js";
import {
  enforceRateLimit,
  requireAuth,
  resolveUserAuthorization,
} from "../security/auth-middleware.js";
import {
  clearAuthCookies,
  getAccessTtlSeconds,
  getRefreshTtlSeconds,
  readRefreshCookie,
  writeAuthCookies,
} from "../security/cookies.js";
import {
  generateId,
  generateOpaqueToken,
  generateSixDigitCode,
  hashPassword,
  sha256Hex,
  signAccessToken,
  verifyCodeHash,
  verifyPassword,
} from "../security/crypto.js";
import { awardXpAndSyncBadges } from "../security/gamification.js";
import {
  loadInviteSettings,
  recordInviteRedemption,
  releaseInviteCodeSlot,
  reserveInviteCodeSlot,
  validateInviteCode,
} from "../security/invites.js";
import {
  forgotPasswordBodySchema,
  loginBodySchema,
  registerBodySchema,
  requestEmailVerificationBodySchema,
  resetPasswordBodySchema,
  sanitizePlainText,
  verifyEmailBodySchema,
} from "../security/sanitize.js";
import {
  buildVerificationCodeEmailHtml,
  getActiveMailerMode,
  sendTransactionalEmail,
} from "../security/smtp-gmail.js";
import { detectCountryFromRequest } from "../security/geo.js";
import { getTurnstilePublicStatus, verifyTurnstileToken } from "../security/turnstile.js";
import type { AppBindings } from "../types.js";

/** 6-digit OTP lifetime (15 minutes) and maximum failed attempts before automatic lockout. */
const EMAIL_CODE_TTL_MS = 15 * 60 * 1000;
const MAX_OTP_ATTEMPTS = 5;

/** Pre-computed PBKDF2-SHA256 dummy hash to equalize unknown-username login timing. */
let dummyHashPromise: Promise<string> | null = null;
function getDummyPasswordHash(): Promise<string> {
  if (dummyHashPromise === null) {
    dummyHashPromise = hashPassword("VicharDummyTimingGuard!2026");
  }
  return dummyHashPromise;
}

/** Parses `ADMIN_USERNAMES` CSV list into lowercase handles for auto-admin seeding on register. */
function getConfiguredAdmins(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
}

/** Mints a JWT access token + rotating opaque refresh token persisted hashed in D1. */
async function issueSession(
  c: Context<AppBindings>,
  userId: string,
  username: string,
  familyId: string,
): Promise<void> {
  const accessTtl = getAccessTtlSeconds(c.env);
  const refreshTtl = getRefreshTtlSeconds(c.env);
  const accessToken = await signAccessToken({ id: userId, username }, c.env.JWT_ACCESS_SECRET, accessTtl);
  const refreshToken = generateOpaqueToken();
  const tokenHash = await sha256Hex(refreshToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + refreshTtl * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO refresh_tokens (id, token_hash, user_id, family_id, revoked_at, expires_at, created_at)
     VALUES (?, ?, ?, ?, NULL, ?, ?)`,
  )
    .bind(generateId(), tokenHash, userId, familyId, expiresAt, now.toISOString())
    .run();

  writeAuthCookies(c, accessToken, refreshToken);
}

/** Registers authentication, session refresh, email verification, and password reset routes. */
export function createAuthRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/email/status", (c) => {
    const mode = getActiveMailerMode(c.env);
    return c.json({ configured: mode !== "log", mode });
  });

  app.get("/turnstile/status", (c) => {
    return c.json(getTurnstilePublicStatus(c.env));
  });

  app.post("/register", async (c) => {
    if (!(await enforceRateLimit(c, "auth:register", 10, 60))) {
      return c.json({ error: "Too many registration attempts. Please try again in a minute." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = registerBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const turnstile = await verifyTurnstileToken(c, parsed.data.turnstileToken, "signup");
    if (!turnstile.ok) {
      return c.json({ error: turnstile.error }, 403);
    }

    const { username, password, email, inviteCode } = parsed.data;
    const usernameLower = username.toLowerCase();
    const displayName = sanitizePlainText(parsed.data.displayName ?? username) || username;
    const bio = sanitizePlainText(parsed.data.bio ?? "");

    const inviteSettings = await loadInviteSettings(c.env.DB);
    const hasProvidedInvite = (inviteCode ?? "").trim().length > 0;
    if (inviteSettings.inviteOnlyEnabled) {
      const check = await validateInviteCode(c.env.DB, inviteCode);
      if (!check.valid) {
        return c.json(
          { error: check.error ?? "A valid invite code is required to join Vcharr.", code: "INVITE_REQUIRED" },
          403,
        );
      }
    } else if (hasProvidedInvite) {
      const check = await validateInviteCode(c.env.DB, inviteCode);
      if (!check.valid) {
        return c.json({ error: check.error ?? "Invalid invite code." }, 400);
      }
    }

    const existingUsername = await c.env.DB.prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(usernameLower)
      .first();
    if (existingUsername !== null) {
      return c.json({ error: "Username is already taken." }, 409);
    }

    if (email !== undefined) {
      const existingEmail = await c.env.DB.prepare("SELECT id FROM users WHERE email_lower = ?")
        .bind(email)
        .first();
      if (existingEmail !== null) {
        return c.json({ error: "That email address is already in use." }, 409);
      }
    }

    const userId = generateId();
    const passwordHash = await hashPassword(password);
    const nowIso = new Date().toISOString();
    const detectedCountry = detectCountryFromRequest(c.req.raw);

    let invitedByUserId: string | null = null;
    let inviteCodeUsed: string | null = null;
    if (inviteSettings.inviteOnlyEnabled || hasProvidedInvite) {
      const reserved = await reserveInviteCodeSlot(c.env.DB, inviteCode);
      if (!reserved.ok) {
        return c.json(
          { error: reserved.error ?? "Invite code is no longer valid.", code: "INVITE_REQUIRED" },
          403,
        );
      }
      invitedByUserId = reserved.inviterUserId;
      inviteCodeUsed = reserved.code;
    }

    try {
      await c.env.DB.prepare(
        `INSERT INTO users (
           id, username, username_lower, display_name, bio, country, email, email_lower, email_verified,
           invited_by_user_id, invite_code_used, password_hash, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
      )
        .bind(
          userId,
          username,
          usernameLower,
          displayName,
          bio,
          detectedCountry,
          email ?? null,
          email ?? null,
          invitedByUserId,
          inviteCodeUsed,
          passwordHash,
          nowIso,
          nowIso,
        )
        .run();
    } catch (err) {
      if (inviteCodeUsed !== null) {
        await releaseInviteCodeSlot(c.env.DB, inviteCodeUsed);
      }
      throw err;
    }

    if (inviteCodeUsed !== null) {
      await recordInviteRedemption(c.env.DB, inviteCodeUsed, userId);
    }

    // Automatically assign the built-in Platform Admin role if username is listed in ADMIN_USERNAMES.
    if (getConfiguredAdmins(c.env.ADMIN_USERNAMES).includes(usernameLower)) {
      await c.env.DB.prepare(
        "INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_at) VALUES (?, 'role_system_admin', ?)",
      )
        .bind(userId, nowIso)
        .run();
    }

    await issueSession(c, userId, username, generateId());

    let verificationEmailSent = false;
    let deliveryMode = getActiveMailerMode(c.env);
    let emailDeliveryError: string | undefined;

    if (email !== undefined) {
      const code = generateSixDigitCode();
      const codeHash = await sha256Hex(code);
      const expiresAt = new Date(Date.now() + EMAIL_CODE_TTL_MS).toISOString();
      await c.env.DB.prepare(
        `INSERT INTO email_tokens (id, user_id, email_lower, purpose, code_hash, failed_attempts, expires_at, used_at, created_at)
         VALUES (?, ?, ?, 'verify_email', ?, 0, ?, NULL, ?)`,
      )
        .bind(generateId(), userId, email, codeHash, expiresAt, nowIso)
        .run();

      try {
        const delivery = await sendTransactionalEmail(c.env, {
          to: email,
          subject: "Verify your Open Vichar recovery email",
          text: `Your Open Vichar email verification code is ${code}. It expires in 15 minutes.`,
          html: buildVerificationCodeEmailHtml({
            heading: "Verify your recovery email",
            intro: `Hi @${username}, enter this 6-digit code in Open Vichar to verify your recovery email address:`,
            code,
            footer:
              "This code expires in 15 minutes. If you did not sign up for Open Vichar, you can safely ignore this email.",
          }),
        });
        verificationEmailSent = delivery.delivered;
        deliveryMode = delivery.mode;
      } catch (err) {
        console.error("Signup verification email failed:", err);
        emailDeliveryError =
          "Your account was created, but we could not send the verification email. Please retry from Settings.";
      }
    }

    const userRow = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(userId)
      .first<UserRow>();
    const authz = await resolveUserAuthorization(c.env.DB, userId);

    return c.json(
      {
        user: toPublicUser(userRow as UserRow, undefined, {
          includePrivateEmail: true,
          roles: authz?.roles ?? [],
          permissions: authz?.permissions ?? [],
        }),
        ...(email !== undefined
          ? {
              verificationEmailSent,
              deliveryMode,
              ...(emailDeliveryError !== undefined ? { emailDeliveryError } : {}),
            }
          : {}),
      },
      201,
    );
  });

  app.post("/login", async (c) => {
    if (!(await enforceRateLimit(c, "auth:login", 10, 60))) {
      return c.json({ error: "Too many login attempts. Please try again in a minute." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = loginBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const turnstile = await verifyTurnstileToken(c, parsed.data.turnstileToken, "login");
    if (!turnstile.ok) {
      return c.json({ error: turnstile.error }, 403);
    }

    const user = await c.env.DB.prepare("SELECT * FROM users WHERE username_lower = ?")
      .bind(parsed.data.username.toLowerCase())
      .first<UserRow>();

    if (user === null) {
      // Spend constant PBKDF2 work even on unknown usernames to defeat timing enumeration.
      const dummy = await getDummyPasswordHash();
      await verifyPassword(dummy, parsed.data.password).catch(() => false);
      return c.json({ error: "Invalid username or password." }, 401);
    }

    const valid = await verifyPassword(user.password_hash, parsed.data.password);
    if (!valid) {
      return c.json({ error: "Invalid username or password." }, 401);
    }

    if (user.suspended === 1) {
      return c.json(
        {
          error: user.suspended_reason
            ? `This account has been suspended: ${user.suspended_reason}`
            : "This account has been suspended.",
        },
        403,
      );
    }

    // Keep the user's IP-derived country up to date on login.
    const detectedCountry = detectCountryFromRequest(c.req.raw);
    let effectiveUser = user;
    if (detectedCountry !== null && detectedCountry !== user.country) {
      await c.env.DB.prepare("UPDATE users SET country = ? WHERE id = ?")
        .bind(detectedCountry, user.id)
        .run();
      effectiveUser = { ...user, country: detectedCountry };
    }

    await issueSession(c, user.id, user.username, generateId());
    const authz = await resolveUserAuthorization(c.env.DB, user.id);

    return c.json({
      user: toPublicUser(effectiveUser, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/refresh", async (c) => {
    if (!(await enforceRateLimit(c, "auth:refresh", 25, 60))) {
      return c.json({ error: "Too many refresh requests." }, 429);
    }

    const rawToken = readRefreshCookie(c);
    if (!rawToken) {
      clearAuthCookies(c);
      return c.json({ error: "Refresh token missing." }, 401);
    }

    const tokenHash = await sha256Hex(rawToken);
    const stored = await c.env.DB.prepare(
      "SELECT id, user_id, family_id, revoked_at, expires_at FROM refresh_tokens WHERE token_hash = ?",
    )
      .bind(tokenHash)
      .first<{
        id: string;
        user_id: string;
        family_id: string;
        revoked_at: string | null;
        expires_at: string;
      }>();

    const nowIso = new Date().toISOString();
    if (stored === null || stored.expires_at <= nowIso) {
      clearAuthCookies(c);
      return c.json({ error: "Invalid or expired refresh token." }, 401);
    }

    // Reuse detection: if an already-rotated token is presented again, revoke the entire family.
    if (stored.revoked_at !== null) {
      await c.env.DB.prepare(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
      )
        .bind(nowIso, stored.family_id)
        .run();
      clearAuthCookies(c);
      return c.json({ error: "Session compromised. Please log in again." }, 401);
    }

    const user = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(stored.user_id)
      .first<UserRow>();
    if (user === null) {
      clearAuthCookies(c);
      return c.json({ error: "User no longer exists." }, 401);
    }
    if (user.suspended === 1) {
      clearAuthCookies(c);
      return c.json({ error: "This account has been suspended." }, 403);
    }

    await c.env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?")
      .bind(nowIso, stored.id)
      .run();

    await issueSession(c, user.id, user.username, stored.family_id);
    const authz = await resolveUserAuthorization(c.env.DB, user.id);

    return c.json({
      user: toPublicUser(user, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/logout", async (c) => {
    const rawToken = readRefreshCookie(c);
    if (rawToken) {
      const tokenHash = await sha256Hex(rawToken);
      await c.env.DB.prepare(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
      )
        .bind(new Date().toISOString(), tokenHash)
        .run();
    }
    clearAuthCookies(c);
    return c.json({ ok: true });
  });

  app.get("/me", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    const user = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    if (user === null) {
      clearAuthCookies(c);
      return c.json({ error: "User not found." }, 401);
    }
    // Backfill or refresh IP-detected country whenever the edge provides a valid region.
    const detectedCountry = detectCountryFromRequest(c.req.raw);
    let effectiveUser = user;
    if (detectedCountry !== null && detectedCountry !== user.country) {
      await c.env.DB.prepare("UPDATE users SET country = ? WHERE id = ?")
        .bind(detectedCountry, user.id)
        .run();
      effectiveUser = { ...user, country: detectedCountry };
    }
    const authz = await resolveUserAuthorization(c.env.DB, user.id);
    return c.json({
      user: toPublicUser(effectiveUser, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/email/request-verification", requireAuth, async (c) => {
    if (!(await enforceRateLimit(c, "auth:email-req", 6, 60))) {
      return c.json({ error: "Too many verification requests. Please wait a minute." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = requestEmailVerificationBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const authUser = c.get("authUser")!;
    const existing = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    if (existing === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const emailLower = parsed.data.email;
    const clash = await c.env.DB.prepare("SELECT id FROM users WHERE email_lower = ? AND id != ?")
      .bind(emailLower, authUser.id)
      .first();
    if (clash !== null) {
      return c.json({ error: "That email address is already in use." }, 409);
    }

    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
    if (existing.email_lower === emailLower && existing.email_verified === 1) {
      return c.json({
        ok: true,
        alreadyVerified: true,
        message: "Your email address is already verified.",
        user: toPublicUser(existing, undefined, {
          includePrivateEmail: true,
          roles: authz?.roles ?? [],
          permissions: authz?.permissions ?? [],
        }),
      });
    }

    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      "UPDATE users SET email = ?, email_lower = ?, email_verified = 0, updated_at = ? WHERE id = ?",
    )
      .bind(emailLower, emailLower, nowIso, authUser.id)
      .run();

    const code = generateSixDigitCode();
    const codeHash = await sha256Hex(code);
    const expiresAt = new Date(Date.now() + EMAIL_CODE_TTL_MS).toISOString();

    await c.env.DB.prepare(
      "UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND purpose = 'verify_email' AND used_at IS NULL",
    )
      .bind(nowIso, authUser.id)
      .run();
    await c.env.DB.prepare(
      `INSERT INTO email_tokens (id, user_id, email_lower, purpose, code_hash, failed_attempts, expires_at, used_at, created_at)
       VALUES (?, ?, ?, 'verify_email', ?, 0, ?, NULL, ?)`,
    )
      .bind(generateId(), authUser.id, emailLower, codeHash, expiresAt, nowIso)
      .run();

    let delivery;
    try {
      delivery = await sendTransactionalEmail(c.env, {
        to: emailLower,
        subject: "Verify your Open Vichar recovery email",
        text: `Your Open Vichar email verification code is ${code}. It expires in 15 minutes.`,
        html: buildVerificationCodeEmailHtml({
          heading: "Verify your recovery email",
          intro: `Hi @${existing.username}, enter this 6-digit code in Open Vichar to verify your recovery email address:`,
          code,
          footer:
            "This code expires in 15 minutes. If you did not request this code, you can safely ignore this email.",
        }),
      });
    } catch (err) {
      console.error("Email verification delivery failed:", err);
      return c.json(
        { error: "Unable to deliver verification email. Please verify server email credentials." },
        502,
      );
    }

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();

    return c.json({
      ok: true,
      delivered: delivery.delivered,
      deliveryMode: delivery.mode,
      message: delivery.delivered
        ? `Verification code emailed to ${emailLower}. Check your inbox (and spam folder).`
        : "Live email delivery is not configured on the server yet.",
      user: toPublicUser(updated ?? existing, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/email/verify", requireAuth, async (c) => {
    if (!(await enforceRateLimit(c, "auth:email-verify", 10, 60))) {
      return c.json({ error: "Too many verification attempts. Please try again shortly." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = verifyEmailBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const authUser = c.get("authUser")!;
    const nowIso = new Date().toISOString();
    const token = await c.env.DB.prepare(
      `SELECT id, email_lower, code_hash, failed_attempts
       FROM email_tokens
       WHERE user_id = ? AND purpose = 'verify_email' AND used_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(authUser.id, nowIso)
      .first<{ id: string; email_lower: string; code_hash: string; failed_attempts: number }>();

    if (token === null) {
      return c.json({ error: "Invalid or expired verification code." }, 400);
    }

    const matched = await verifyCodeHash(parsed.data.code, token.code_hash);
    if (!matched) {
      const nextAttempts = token.failed_attempts + 1;
      await c.env.DB.prepare(
        "UPDATE email_tokens SET failed_attempts = ?, used_at = CASE WHEN ? >= ? THEN ? ELSE used_at END WHERE id = ?",
      )
        .bind(nextAttempts, nextAttempts, MAX_OTP_ATTEMPTS, nowIso, token.id)
        .run();
      return c.json(
        {
          error:
            nextAttempts >= MAX_OTP_ATTEMPTS
              ? "Too many invalid attempts. Please request a new verification code."
              : "Invalid or expired verification code.",
        },
        400,
      );
    }

    await c.env.DB.prepare("UPDATE email_tokens SET used_at = ? WHERE id = ?")
      .bind(nowIso, token.id)
      .run();
    await c.env.DB.prepare(
      "UPDATE users SET email = ?, email_lower = ?, email_verified = 1, updated_at = ? WHERE id = ?",
    )
      .bind(token.email_lower, token.email_lower, nowIso, authUser.id)
      .run();

    await awardXpAndSyncBadges(c.env.DB, authUser.id, 30, { touchStreak: true }).catch(
      () => undefined,
    );

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);

    return c.json({
      ok: true,
      message: "Recovery email verified.",
      user: toPublicUser(updated as UserRow, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  app.post("/forgot-password", async (c) => {
    if (!(await enforceRateLimit(c, "auth:forgot", 6, 60))) {
      return c.json({ error: "Too many reset requests. Please try again in a minute." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = forgotPasswordBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const turnstile = await verifyTurnstileToken(c, parsed.data.turnstileToken, "forgot-password");
    if (!turnstile.ok) {
      return c.json({ error: turnstile.error }, 403);
    }

    const emailLower = parsed.data.email;
    const mode = getActiveMailerMode(c.env);
    const genericResponse = {
      ok: true,
      delivered: mode !== "log",
      deliveryMode: mode,
      message:
        mode !== "log"
          ? "If a verified account matches that email, a 6-digit reset code has been emailed to your inbox."
          : "Live email delivery is not configured on the server yet.",
    };

    const user = await c.env.DB.prepare(
      "SELECT id, username FROM users WHERE email_lower = ? AND email_verified = 1",
    )
      .bind(emailLower)
      .first<{ id: string; username: string }>();
    if (user === null) {
      return c.json(genericResponse);
    }

    const nowIso = new Date().toISOString();
    const code = generateSixDigitCode();
    const codeHash = await sha256Hex(code);
    const expiresAt = new Date(Date.now() + EMAIL_CODE_TTL_MS).toISOString();

    await c.env.DB.prepare(
      "UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND purpose = 'reset_password' AND used_at IS NULL",
    )
      .bind(nowIso, user.id)
      .run();
    await c.env.DB.prepare(
      `INSERT INTO email_tokens (id, user_id, email_lower, purpose, code_hash, failed_attempts, expires_at, used_at, created_at)
       VALUES (?, ?, ?, 'reset_password', ?, 0, ?, NULL, ?)`,
    )
      .bind(generateId(), user.id, emailLower, codeHash, expiresAt, nowIso)
      .run();

    try {
      const delivery = await sendTransactionalEmail(c.env, {
        to: emailLower,
        subject: "Reset your Open Vichar password",
        text: `Your Open Vichar password reset code is ${code}. It expires in 15 minutes.`,
        html: buildVerificationCodeEmailHtml({
          heading: "Reset your Open Vichar password",
          intro: `We received a request to reset the password for @${user.username}. Enter this 6-digit code in Open Vichar:`,
          code,
          footer:
            "This code expires in 15 minutes. If you did not request a password reset, you can safely ignore this email.",
        }),
      });
      return c.json({ ...genericResponse, delivered: delivery.delivered, deliveryMode: delivery.mode });
    } catch (err) {
      console.error("Password reset email failed:", err);
      return c.json(
        { error: "Unable to deliver password reset email. Please verify server email credentials." },
        502,
      );
    }
  });

  app.post("/reset-password", async (c) => {
    if (!(await enforceRateLimit(c, "auth:reset", 10, 60))) {
      return c.json({ error: "Too many password reset attempts. Please try again shortly." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = resetPasswordBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const nowIso = new Date().toISOString();
    const token = await c.env.DB.prepare(
      `SELECT id, user_id, code_hash, failed_attempts
       FROM email_tokens
       WHERE email_lower = ? AND purpose = 'reset_password' AND used_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(parsed.data.email, nowIso)
      .first<{ id: string; user_id: string; code_hash: string; failed_attempts: number }>();

    if (token === null) {
      return c.json({ error: "Invalid or expired reset code." }, 400);
    }

    const matched = await verifyCodeHash(parsed.data.code, token.code_hash);
    if (!matched) {
      const nextAttempts = token.failed_attempts + 1;
      await c.env.DB.prepare(
        "UPDATE email_tokens SET failed_attempts = ?, used_at = CASE WHEN ? >= ? THEN ? ELSE used_at END WHERE id = ?",
      )
        .bind(nextAttempts, nextAttempts, MAX_OTP_ATTEMPTS, nowIso, token.id)
        .run();
      return c.json(
        {
          error:
            nextAttempts >= MAX_OTP_ATTEMPTS
              ? "Too many invalid attempts. Please request a new password reset code."
              : "Invalid or expired reset code.",
        },
        400,
      );
    }

    const passwordHash = await hashPassword(parsed.data.newPassword);
    await Promise.all([
      c.env.DB.prepare("UPDATE email_tokens SET used_at = ? WHERE id = ?")
        .bind(nowIso, token.id)
        .run(),
      c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(passwordHash, nowIso, token.user_id)
        .run(),
      c.env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(nowIso, token.user_id)
        .run(),
    ]);

    clearAuthCookies(c);
    return c.json({
      ok: true,
      message: "Password has been reset. You can now sign in with your new password.",
    });
  });

  return app;
}
