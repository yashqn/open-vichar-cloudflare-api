import type { Context } from "hono";
import type { AppBindings } from "../types.js";

export type TurnstileAction = "signup" | "login" | "forgot-password";

interface SiteverifyResponse {
  success?: boolean;
  action?: string;
  hostname?: string;
  "error-codes"?: string[];
}

function parseExpectedHostnames(raw: string | undefined): Set<string> {
  return new Set(
    (raw ?? "")
      .split(",")
      .map((hostname) => hostname.trim().toLowerCase())
      .filter((hostname) => hostname.length > 0),
  );
}

/** Returns public Turnstile widget configuration for frontend clients. */
export function getTurnstilePublicStatus(env: AppBindings["Bindings"]): {
  enabled: boolean;
  siteKey: string | null;
} {
  const siteKey = env.TURNSTILE_SITEKEY?.trim() ?? "";
  const secret = env.TURNSTILE_SECRET?.trim() ?? "";
  const enabled = siteKey.length > 0 && secret.length > 0;
  return {
    enabled,
    siteKey: enabled ? siteKey : null,
  };
}

/**
 * Canonical server-side Cloudflare Turnstile Siteverify check.
 * Fails closed (returns `{ ok: false }`) whenever `TURNSTILE_SECRET` is configured and
 * the token is missing, invalid, replayed, mismatched in action, or from an unapproved hostname.
 */
export async function verifyTurnstileToken(
  c: Context<AppBindings>,
  token: string | undefined,
  expectedAction: TurnstileAction,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const secret = c.env.TURNSTILE_SECRET?.trim() ?? "";
  if (secret.length === 0) {
    return { ok: true };
  }

  const expectedHostnames = parseExpectedHostnames(c.env.TURNSTILE_HOSTNAMES);
  if (
    typeof token !== "string" ||
    token.trim().length === 0 ||
    token.length > 2048 ||
    expectedHostnames.size === 0
  ) {
    return { ok: false, error: "Please complete the human verification check and try again." };
  }

  const clientIp =
    c.req.header("cf-connecting-ip") ??
    c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
    undefined;

  const form = new URLSearchParams({
    secret,
    response: token.trim(),
  });
  if (clientIp) {
    form.set("remoteip", clientIp);
  }

  let result: SiteverifyResponse;
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(10_000),
      body: form,
    });
    if (!response.ok) {
      return { ok: false, error: "Bot verification service unavailable. Please try again." };
    }
    result = (await response.json()) as SiteverifyResponse;
  } catch {
    return { ok: false, error: "Bot verification could not be completed. Please try again." };
  }

  const returnedHostname = (result.hostname ?? "").toLowerCase();
  if (
    result.success !== true ||
    result.action !== expectedAction ||
    !expectedHostnames.has(returnedHostname)
  ) {
    return { ok: false, error: "Human verification failed or expired. Please try again." };
  }

  return { ok: true };
}
