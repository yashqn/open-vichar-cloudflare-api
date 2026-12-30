import { generateId } from "./crypto.js";

export interface InvitePlatformSettings {
  inviteOnlyEnabled: boolean;
  regularPerDay: number;
  verifiedPerDay: number;
}

export const DEFAULT_INVITE_SETTINGS: InvitePlatformSettings = {
  inviteOnlyEnabled: true,
  regularPerDay: 3,
  verifiedPerDay: 7,
};

const INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** Normalizes a user-entered invite code (uppercase, trimmed). */
export function normalizeInviteCode(raw: string | null | undefined): string {
  if (!raw) {
    return "";
  }
  return raw.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 40);
}

/** Generates a readable, high-entropy Vcharr invite code (e.g. `VCHARR-K8M4-Q9X2`). */
export function generateInviteCode(prefix = "VCHARR"): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let partA = "";
  let partB = "";
  for (let i = 0; i < 4; i += 1) {
    partA += INVITE_ALPHABET[(bytes[i] ?? 0) % INVITE_ALPHABET.length] ?? "A";
    partB += INVITE_ALPHABET[(bytes[i + 4] ?? 0) % INVITE_ALPHABET.length] ?? "B";
  }
  return `${prefix}-${partA}-${partB}`;
}

function parseBoundedInt(raw: string | null | undefined, fallback: number, min: number, max: number): number {
  if (raw === null || raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) {
    return fallback;
  }
  return Math.min(max, Math.max(min, n));
}

/** Reads live invite settings from D1 `platform_settings` (toggleable in Admin Portal with zero redeploy). */
export async function loadInviteSettings(db: D1Database): Promise<InvitePlatformSettings> {
  const rows = await db
    .prepare(
      `SELECT key, value FROM platform_settings
       WHERE key IN ('invite_only_enabled', 'invites_per_day_regular', 'invites_per_day_verified')`,
    )
    .all<{ key: string; value: string | null }>()
    .catch(() => ({ results: [] as { key: string; value: string | null }[] }));

  const map = new Map<string, string | null>();
  for (const row of rows.results) {
    map.set(row.key, row.value);
  }

  const enabledRaw = map.get("invite_only_enabled");
  const inviteOnlyEnabled =
    enabledRaw === undefined
      ? DEFAULT_INVITE_SETTINGS.inviteOnlyEnabled
      : enabledRaw === "1" || enabledRaw === "true";

  return {
    inviteOnlyEnabled,
    regularPerDay: parseBoundedInt(
      map.get("invites_per_day_regular"),
      DEFAULT_INVITE_SETTINGS.regularPerDay,
      0,
      100,
    ),
    verifiedPerDay: parseBoundedInt(
      map.get("invites_per_day_verified"),
      DEFAULT_INVITE_SETTINGS.verifiedPerDay,
      0,
      200,
    ),
  };
}

export interface InviteCodeRow {
  code: string;
  creator_user_id: string | null;
  is_admin_code: number;
  max_uses: number;
  used_count: number;
  target_email: string | null;
  note: string | null;
  revoked: number;
  expires_at: string | null;
  created_at: string;
  last_used_at: string | null;
}

export interface InviteValidationResult {
  valid: boolean;
  code: string;
  error?: string;
  row?: InviteCodeRow;
  inviterUsername?: string | null;
}

/** Validates an invite code without consuming it. */
export async function validateInviteCode(
  db: D1Database,
  rawCode: string | null | undefined,
): Promise<InviteValidationResult> {
  const code = normalizeInviteCode(rawCode);
  if (code.length < 4) {
    return {
      valid: false,
      code,
      error: "Vcharr is currently invite-only. Please enter a valid invite code or join the waitlist.",
    };
  }

  const row = await db
    .prepare("SELECT * FROM invite_codes WHERE code = ?")
    .bind(code)
    .first<InviteCodeRow>();

  if (row === null) {
    return { valid: false, code, error: "Invite code not found. Please check the code and try again." };
  }
  if (row.revoked === 1) {
    return { valid: false, code, error: "This invite code has been revoked." };
  }
  if (row.expires_at !== null && row.expires_at <= new Date().toISOString()) {
    return { valid: false, code, error: "This invite code has expired." };
  }
  if (row.used_count >= row.max_uses) {
    return { valid: false, code, error: "This invite code has already been used." };
  }

  let inviterUsername: string | null = null;
  if (row.creator_user_id !== null) {
    const creator = await db
      .prepare("SELECT username FROM users WHERE id = ?")
      .bind(row.creator_user_id)
      .first<{ username: string }>();
    inviterUsername = creator?.username ?? null;
  }

  return { valid: true, code, row, inviterUsername };
}

/**
 * Atomically reserves 1 slot on a valid invite code BEFORE inserting the new user row.
 * Call `recordInviteRedemption` after the user row exists (to satisfy the `users(id)` FK),
 * or `releaseInviteCodeSlot` if user creation fails.
 */
export async function reserveInviteCodeSlot(
  db: D1Database,
  rawCode: string | null | undefined,
): Promise<{ ok: boolean; code: string; inviterUserId: string | null; error?: string }> {
  const check = await validateInviteCode(db, rawCode);
  if (!check.valid || check.row === undefined) {
    return {
      ok: false,
      code: check.code,
      inviterUserId: null,
      error: check.error ?? "Invalid invite code.",
    };
  }

  const nowIso = new Date().toISOString();
  const updateRes = await db
    .prepare(
      `UPDATE invite_codes
       SET used_count = used_count + 1, last_used_at = ?
       WHERE code = ? AND revoked = 0 AND used_count < max_uses
         AND (expires_at IS NULL OR expires_at > ?)`,
    )
    .bind(nowIso, check.code, nowIso)
    .run();

  if ((updateRes.meta.changes ?? 0) === 0) {
    return {
      ok: false,
      code: check.code,
      inviterUserId: null,
      error: "This invite code is no longer available.",
    };
  }

  return {
    ok: true,
    code: check.code,
    inviterUserId: check.row.creator_user_id,
  };
}

/** Releases a previously reserved invite slot if user insertion fails. */
export async function releaseInviteCodeSlot(db: D1Database, code: string): Promise<void> {
  await db
    .prepare(
      `UPDATE invite_codes
       SET used_count = CASE WHEN used_count > 0 THEN used_count - 1 ELSE 0 END
       WHERE code = ?`,
    )
    .bind(code)
    .run()
    .catch(() => undefined);
}

/** Records a completed invite redemption AFTER the new user row has been inserted in `users`. */
export async function recordInviteRedemption(
  db: D1Database,
  code: string,
  redeemedByUserId: string,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO invite_redemptions (id, code, redeemed_by_user_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(generateId(), code, redeemedByUserId, new Date().toISOString())
    .run();
}

/** Counts member-generated invite codes minted by a user during the current UTC day. */
export async function countUserInvitesMintedToday(db: D1Database, userId: string): Promise<number> {
  const todayUtc = new Date().toISOString().slice(0, 10);
  const res = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM invite_codes
       WHERE creator_user_id = ? AND is_admin_code = 0 AND substr(created_at, 1, 10) = ?`,
    )
    .bind(userId, todayUtc)
    .first<{ cnt: number }>();
  return res?.cnt ?? 0;
}

/** Builds clean HTML email body for waitlist invite approval. */
export function buildInviteEmailHtml(params: {
  code: string;
  inviteUrl: string;
}): string {
  const esc = (s: string) =>
    s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
  return [
    '<div style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:500px;margin:0 auto;padding:28px 20px;color:#0f1419;background:#ffffff;">',
    '<div style="font-size:21px;font-weight:800;letter-spacing:-0.02em;margin-bottom:8px;">Vcharr · विचार</div>',
    '<h2 style="font-size:19px;margin:14px 0 8px;">Your invite to Vcharr is ready</h2>',
    '<p style="font-size:15px;line-height:1.55;color:#333;margin:0 0 18px;">Welcome to Vcharr—a calm, thoughtful corner of the internet for meaningful ideas and conversation. Use your personal invite code below to create your account:</p>',
    `<div style="font-size:24px;font-weight:800;letter-spacing:0.12em;padding:16px 20px;border:1px solid #d0d7de;border-radius:12px;background:#f6f8fa;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${esc(params.code)}</div>`,
    `<p style="text-align:center;margin:20px 0;"><a href="${esc(params.inviteUrl)}" style="display:inline-block;padding:12px 24px;border-radius:999px;background:#0f1419;color:#ffffff;font-weight:700;text-decoration:none;">Accept Invite &amp; Join Vcharr</a></p>`,
    '<p style="font-size:13px;line-height:1.5;color:#57606a;margin:18px 0 0;">This is a single-use invite code. If you did not request an invite to Vcharr, you can safely ignore this message.</p>',
    "</div>",
  ].join("");
}
