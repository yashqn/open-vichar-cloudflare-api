import type { AuthUser } from "../types.js";

/**
 * Web Crypto security primitives designed for Cloudflare Workers' V8 isolate runtime.
 * - Passwords use PBKDF2-SHA256 (100,000 iterations, 16-byte random salt) running in
 *   native BoringSSL within the Free Tier 10 ms CPU budget.
 * - JWT access tokens use HMAC-SHA256 (`HS256`) with strict expiry validation.
 * - Refresh tokens and 6-digit OTPs are stored exclusively as SHA-256 hex digests
 *   and verified via constant-time byte comparison.
 */

const PBKDF2_ITERATIONS = 100_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Generates a 24-character hex identifier (compatible with existing URL/ID patterns). */
export function generateId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/** Generates a cryptographically strong opaque token (32 random bytes, base64url). */
export function generateOpaqueToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Generates a cryptographically unbiased 6-digit numeric OTP (`100000`–`999999`). */
export function generateSixDigitCode(): string {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / 900_000) * 900_000;
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0] ?? 0;
  } while (value >= limit);
  return String(100_000 + (value % 900_000));
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function base64UrlDecode(input: string): Uint8Array | null {
  try {
    const padded = input.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (input.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

/** Constant-time byte array equality check to prevent timing side-channel attacks. */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/** Computes a SHA-256 hex digest of an input string (refresh tokens & 6-digit OTP codes). */
export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

/** Constant-time verification of a 6-digit OTP against its stored SHA-256 hex digest. */
export async function verifyCodeHash(code: string, expectedHex: string): Promise<boolean> {
  const actualHex = await sha256Hex(code.trim());
  return timingSafeEqualBytes(encoder.encode(actualHex), encoder.encode(expectedHex));
}

/** Hashes a password with PBKDF2-SHA256 (`pbkdf2_sha256$<iterations>$<saltHex>$<hashHex>`). */
export async function hashPassword(password: string): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    256,
  );
  return `pbkdf2_sha256$${String(PBKDF2_ITERATIONS)}$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(derived))}`;
}

/** Verifies a password against a stored PBKDF2-SHA256 hash using constant-time comparison. */
export async function verifyPassword(storedHash: string, password: string): Promise<boolean> {
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
    return false;
  }
  const iterations = Number.parseInt(parts[1] ?? "", 10);
  const salt = hexToBytes(parts[2] ?? "");
  const expected = hexToBytes(parts[3] ?? "");
  if (!Number.isFinite(iterations) || iterations < 10_000 || salt === null || expected === null) {
    return false;
  }
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    keyMaterial,
    expected.length * 8,
  );
  return timingSafeEqualBytes(new Uint8Array(derived), expected);
}

/** Signs a compact HS256 JWT access token with `sub`, `username`, `iat`, and `exp` claims. */
export async function signAccessToken(
  user: AuthUser,
  secret: string,
  ttlSeconds: number,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payloadB64 = base64UrlEncode(
    encoder.encode(
      JSON.stringify({
        sub: user.id,
        username: user.username,
        iat: now,
        exp: now + ttlSeconds,
      }),
    ),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput));
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

/** Verifies an HS256 JWT access token signature and expiration; returns `null` if invalid. */
export async function verifyAccessToken(token: string, secret: string): Promise<AuthUser | null> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) {
    return null;
  }
  const sigBytes = base64UrlDecode(sigB64);
  if (sigBytes === null) {
    return null;
  }
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!valid) {
    return null;
  }
  const payloadBytes = base64UrlDecode(payloadB64);
  if (payloadBytes === null) {
    return null;
  }
  try {
    const payload = JSON.parse(decoder.decode(payloadBytes)) as {
      sub?: unknown;
      username?: unknown;
      exp?: unknown;
    };
    const now = Math.floor(Date.now() / 1000);
    if (
      typeof payload.sub !== "string" ||
      typeof payload.username !== "string" ||
      typeof payload.exp !== "number" ||
      payload.exp <= now
    ) {
      return null;
    }
    return { id: payload.sub, username: payload.username };
  } catch {
    return null;
  }
}
