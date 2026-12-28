import type { Context } from "hono";
import { getTurnstilePublicConfig } from "turnstile-edge-kit";
import { verifyHonoTurnstile } from "turnstile-edge-kit/hono";
import type { AppBindings } from "../types.js";

export type TurnstileAction = "signup" | "login" | "forgot-password";

/** Returns public Turnstile widget configuration for frontend clients. */
export function getTurnstilePublicStatus(env: AppBindings["Bindings"]): {
  enabled: boolean;
  siteKey: string | null;
} {
  return getTurnstilePublicConfig({
    siteKey: env.TURNSTILE_SITEKEY,
    secret: env.TURNSTILE_SECRET,
  });
}

/**
 * Server-side Cloudflare Turnstile Siteverify check powered by `turnstile-edge-kit/hono`.
 * Fails closed whenever `TURNSTILE_SECRET` is configured and the token is missing, invalid,
 * replayed, mismatched in action, or from an unapproved hostname.
 */
export async function verifyTurnstileToken(
  c: Context<AppBindings>,
  token: string | undefined,
  expectedAction: TurnstileAction,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const result = await verifyHonoTurnstile(c, {
    secret: c.env.TURNSTILE_SECRET,
    token,
    expectedAction,
    expectedHostnames: c.env.TURNSTILE_HOSTNAMES,
    allowMissingSecret: true,
  });

  if (!result.ok) {
    return { ok: false, error: result.error };
  }
  return { ok: true };
}
