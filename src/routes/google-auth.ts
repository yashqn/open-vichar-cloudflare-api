import { Hono, type Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { UserRow } from "../db/queries.js";
import { enforceRateLimit } from "../security/auth-middleware.js";
import {
  getAccessTtlSeconds,
  getRefreshTtlSeconds,
  writeAuthCookies,
} from "../security/cookies.js";
import {
  base64UrlEncode,
  generateId,
  generateOpaqueToken,
  sha256Hex,
  signAccessToken,
  timingSafeEqualBytes,
} from "../security/crypto.js";
import { detectCountryFromRequest } from "../security/geo.js";
import {
  loadInviteSettings,
  normalizeInviteCode,
  recordInviteRedemption,
  releaseInviteCodeSlot,
  reserveInviteCodeSlot,
} from "../security/invites.js";
import { sanitizePlainText } from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/**
 * Native Google OAuth 2.0 Authorization Code + PKCE (`S256`) routes for Open Vichar.
 *
 * Security controls:
 * - PKCE (`code_verifier` + `S256` `code_challenge`) prevents authorization code interception.
 * - Double-submit `state` validation (HttpOnly `SameSite=Lax` cookie + single-use D1 row)
 *   defeats login CSRF and replay attacks.
 * - Safe email linking: only links to an existing password account when BOTH Google and
 *   Open Vichar have verified that email address (prevents account pre-hijacking).
 */

const OAUTH_STATE_COOKIE = "ov_oauth_state";
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const encoder = new TextEncoder();

function isGoogleConfigured(env: AppBindings["Bindings"]): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID?.trim() && env.GOOGLE_CLIENT_SECRET?.trim());
}

function getConfiguredAdmins(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
}

/** Computes a PKCE S256 code challenge from a high-entropy verifier string. */
async function computePkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

/** Generates a 48-byte base64url PKCE code verifier (RFC 7636 compliant). */
function generateCodeVerifier(): string {
  const bytes = new Uint8Array(48);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Sanitizes a Google profile avatar URL so only safe HTTPS image origins are stored. */
function safeGoogleAvatarUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return null;
  }
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:") {
      return parsed.toString().slice(0, 500);
    }
    return null;
  } catch {
    return null;
  }
}

/** Derives a unique, valid Open Vichar username (`[a-z0-9_]{3,30}`) from a Google profile. */
async function generateUniqueUsername(
  db: D1Database,
  email: string | null,
  name: string | null,
): Promise<string> {
  const rawSeed = email?.split("@")[0] ?? name ?? "user";
  let base = rawSeed
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 20);
  if (base.length < 3) {
    base = `user_${base || "ov"}`;
  }

  for (let attempt = 0; attempt < 12; attempt += 1) {
    const suffix =
      attempt === 0
        ? ""
        : `_${String(Math.floor(1000 + (crypto.getRandomValues(new Uint32Array(1))[0] ?? 0) % 9000))}`;
    const candidate = `${base}${suffix}`.slice(0, 30);
    const exists = await db
      .prepare("SELECT id FROM users WHERE username_lower = ?")
      .bind(candidate.toLowerCase())
      .first();
    if (exists === null) {
      return candidate;
    }
  }
  return `user_${generateId().slice(0, 10)}`;
}

/** Mints first-party JWT + rotating refresh cookies for a Google-authenticated user. */
async function issueOAuthSession(
  c: Context<AppBindings>,
  userId: string,
  username: string,
): Promise<void> {
  const accessTtl = getAccessTtlSeconds(c.env);
  const refreshTtl = getRefreshTtlSeconds(c.env);
  const accessToken = await signAccessToken(
    { id: userId, username },
    c.env.JWT_ACCESS_SECRET,
    accessTtl,
  );
  const refreshToken = generateOpaqueToken();
  const tokenHash = await sha256Hex(refreshToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + refreshTtl * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO refresh_tokens (id, token_hash, user_id, family_id, revoked_at, expires_at, created_at)
     VALUES (?, ?, ?, ?, NULL, ?, ?)`,
  )
    .bind(generateId(), tokenHash, userId, generateId(), expiresAt, now.toISOString())
    .run();

  writeAuthCookies(c, accessToken, refreshToken);
}

/** Registers Google OAuth status, start, and callback routes under `/api/auth/google`. */
export function createGoogleAuthRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/status", (c) => {
    const origin = new URL(c.req.url).origin;
    return c.json({
      configured: isGoogleConfigured(c.env),
      redirectUri: `${origin}/api/auth/google/callback`,
    });
  });

  app.get("/start", async (c) => {
    if (!(await enforceRateLimit(c, "auth:google-start", 20, 60))) {
      return c.redirect("/login?oauth_error=rate_limited", 302);
    }

    const mode = c.req.query("mode") === "register" ? "register" : "login";
    const inviteCode = normalizeInviteCode(c.req.query("invite")) || null;
    const origin = new URL(c.req.url).origin;
    const redirectUri = `${origin}/api/auth/google/callback`;

    if (!isGoogleConfigured(c.env)) {
      return c.redirect(`/${mode}?oauth_error=not_configured`, 302);
    }

    const state = generateOpaqueToken();
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = await computePkceChallenge(codeVerifier);
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + OAUTH_STATE_TTL_MS).toISOString();

    // Opportunistically prune expired states and persist the new single-use PKCE state.
    await c.env.DB.prepare("DELETE FROM oauth_states WHERE expires_at <= ?").bind(nowIso).run();
    await c.env.DB.prepare(
      "INSERT INTO oauth_states (state, code_verifier, mode, invite_code, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(state, codeVerifier, mode, inviteCode, expiresAt, nowIso)
      .run();

    setCookie(c, OAUTH_STATE_COOKIE, state, {
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/api/auth/google",
      maxAge: Math.floor(OAUTH_STATE_TTL_MS / 1000),
    });

    const params = new URLSearchParams({
      client_id: c.env.GOOGLE_CLIENT_ID!.trim(),
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid email profile",
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      prompt: "select_account",
    });

    return c.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`, 302);
  });

  app.get("/callback", async (c) => {
    if (!(await enforceRateLimit(c, "auth:google-cb", 20, 60))) {
      return c.redirect("/login?oauth_error=rate_limited", 302);
    }

    const cookieState = getCookie(c, OAUTH_STATE_COOKIE) ?? "";
    deleteCookie(c, OAUTH_STATE_COOKIE, {
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/api/auth/google",
    });

    const oauthError = c.req.query("error");
    if (oauthError) {
      return c.redirect("/login?oauth_error=cancelled", 302);
    }

    const code = c.req.query("code") ?? "";
    const state = c.req.query("state") ?? "";
    if (
      !code ||
      !state ||
      !cookieState ||
      !timingSafeEqualBytes(encoder.encode(state), encoder.encode(cookieState))
    ) {
      return c.redirect("/login?oauth_error=invalid_state", 302);
    }

    const storedState = await c.env.DB.prepare(
      "SELECT state, code_verifier, mode, invite_code, expires_at FROM oauth_states WHERE state = ?",
    )
      .bind(state)
      .first<{
        state: string;
        code_verifier: string;
        mode: string;
        invite_code: string | null;
        expires_at: string;
      }>();

    // Delete state immediately so every authorization callback is strictly single-use.
    await c.env.DB.prepare("DELETE FROM oauth_states WHERE state = ?").bind(state).run();

    const nowIso = new Date().toISOString();
    const fallbackRoute = storedState?.mode === "register" ? "/register" : "/login";
    if (storedState === null || storedState.expires_at <= nowIso) {
      return c.redirect(`${fallbackRoute}?oauth_error=expired_state`, 302);
    }

    if (!isGoogleConfigured(c.env)) {
      return c.redirect(`${fallbackRoute}?oauth_error=not_configured`, 302);
    }

    const origin = new URL(c.req.url).origin;
    const redirectUri = `${origin}/api/auth/google/callback`;

    // 1. Exchange the authorization code + PKCE verifier for a Google OAuth token.
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: c.env.GOOGLE_CLIENT_ID!.trim(),
        client_secret: c.env.GOOGLE_CLIENT_SECRET!.trim(),
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
        code_verifier: storedState.code_verifier,
      }).toString(),
    });

    if (!tokenRes.ok) {
      console.error("Google token exchange failed:", tokenRes.status);
      return c.redirect(`${fallbackRoute}?oauth_error=token_exchange_failed`, 302);
    }

    const tokenJson = (await tokenRes.json().catch(() => null)) as {
      access_token?: unknown;
    } | null;
    if (typeof tokenJson?.access_token !== "string" || tokenJson.access_token.length === 0) {
      return c.redirect(`${fallbackRoute}?oauth_error=token_exchange_failed`, 302);
    }

    // 2. Fetch the verified OpenID Connect user profile from Google.
    const profileRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: `Bearer ${tokenJson.access_token}` },
    });
    if (!profileRes.ok) {
      console.error("Google userinfo lookup failed:", profileRes.status);
      return c.redirect(`${fallbackRoute}?oauth_error=profile_failed`, 302);
    }

    const profile = (await profileRes.json().catch(() => null)) as {
      sub?: unknown;
      email?: unknown;
      email_verified?: unknown;
      name?: unknown;
      picture?: unknown;
    } | null;

    const googleSub = typeof profile?.sub === "string" ? profile.sub.trim() : "";
    if (!googleSub) {
      return c.redirect(`${fallbackRoute}?oauth_error=profile_failed`, 302);
    }

    const googleEmail =
      typeof profile?.email === "string" && profile.email.trim().length > 0
        ? profile.email.trim().toLowerCase()
        : null;
    const googleEmailVerified = profile?.email_verified === true;
    const googleName =
      typeof profile?.name === "string" ? sanitizePlainText(profile.name).slice(0, 60) : null;
    const googleAvatar = safeGoogleAvatarUrl(profile?.picture);
    const detectedCountry = detectCountryFromRequest(c.req.raw);

    // 3. Look up existing Google-linked user.
    let user = await c.env.DB.prepare("SELECT * FROM users WHERE google_id = ?")
      .bind(googleSub)
      .first<UserRow>();

    if (user !== null) {
      if (user.suspended === 1) {
        return c.redirect(`${fallbackRoute}?oauth_error=suspended`, 302);
      }
      if (detectedCountry !== null && detectedCountry !== user.country) {
        await c.env.DB.prepare("UPDATE users SET country = ? WHERE id = ?")
          .bind(detectedCountry, user.id)
          .run();
      }
      await issueOAuthSession(c, user.id, user.username);
      return c.redirect("/", 302);
    }

    // 4. Safe email match: only auto-link when BOTH Google and Open Vichar verified the email.
    if (googleEmail !== null && googleEmailVerified) {
      const emailOwner = await c.env.DB.prepare("SELECT * FROM users WHERE email_lower = ?")
        .bind(googleEmail)
        .first<UserRow>();
      if (emailOwner !== null) {
        if (emailOwner.suspended === 1) {
          return c.redirect(`${fallbackRoute}?oauth_error=suspended`, 302);
        }
        if (emailOwner.email_verified !== 1) {
          return c.redirect(`${fallbackRoute}?oauth_error=email_unverified`, 302);
        }
        await c.env.DB.prepare(
          "UPDATE users SET google_id = ?, country = COALESCE(?, country), updated_at = ? WHERE id = ?",
        )
          .bind(googleSub, detectedCountry, nowIso, emailOwner.id)
          .run();
        await issueOAuthSession(c, emailOwner.id, emailOwner.username);
        return c.redirect("/", 302);
      }
    }

    // 5. Auto-provision a brand new Vcharr account for first-time Google sign-ins/sign-ups.
    const inviteSettings = await loadInviteSettings(c.env.DB);
    const userId = generateId();
    let invitedByUserId: string | null = null;
    let inviteCodeUsed: string | null = null;

    if (inviteSettings.inviteOnlyEnabled) {
      if (!storedState.invite_code) {
        return c.redirect("/register?oauth_error=invite_required", 302);
      }
      const reserved = await reserveInviteCodeSlot(c.env.DB, storedState.invite_code);
      if (!reserved.ok) {
        return c.redirect("/register?oauth_error=invite_invalid", 302);
      }
      invitedByUserId = reserved.inviterUserId;
      inviteCodeUsed = reserved.code;
    } else if (storedState.invite_code) {
      const reserved = await reserveInviteCodeSlot(c.env.DB, storedState.invite_code);
      if (reserved.ok) {
        invitedByUserId = reserved.inviterUserId;
        inviteCodeUsed = reserved.code;
      }
    }

    const username = await generateUniqueUsername(c.env.DB, googleEmail, googleName);
    const usernameLower = username.toLowerCase();
    const displayName = googleName && googleName.length > 0 ? googleName : username;
    // Non-PBKDF2 sentinel prevents password login until the user explicitly sets a password via reset.
    const oauthPasswordSentinel = `google_oauth$${generateOpaqueToken()}`;

    try {
      await c.env.DB.prepare(
        `INSERT INTO users (
           id, username, username_lower, display_name, bio, country, email, email_lower,
           email_verified, avatar_url, invited_by_user_id, invite_code_used, password_hash, google_id, created_at, updated_at
         ) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          userId,
          username,
          usernameLower,
          displayName,
          detectedCountry,
          googleEmail,
          googleEmail,
          googleEmail !== null && googleEmailVerified ? 1 : 0,
          googleAvatar,
          invitedByUserId,
          inviteCodeUsed,
          oauthPasswordSentinel,
          googleSub,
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

    if (getConfiguredAdmins(c.env.ADMIN_USERNAMES).includes(usernameLower)) {
      await c.env.DB.prepare(
        "INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_at) VALUES (?, 'role_system_admin', ?)",
      )
        .bind(userId, nowIso)
        .run();
    }

    await issueOAuthSession(c, userId, username);
    return c.redirect("/", 302);
  });

  return app;
}
