import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { AppBindings, WorkerEnv } from "../types.js";

/** Short-lived JWT session cookie sent on all API requests (`Path=/`). */
export const ACCESS_COOKIE_NAME = "access_token";

/** Rotating opaque refresh token cookie scoped strictly to `/api/auth`. */
export const REFRESH_COOKIE_NAME = "refresh_token";

/** Resolves the configured Cookie SameSite policy (defaults to `"Strict"` for same-origin Workers). */
export function resolveSameSite(env: WorkerEnv): "Strict" | "Lax" | "None" {
  const raw = env.COOKIE_SAME_SITE?.trim().toLowerCase();
  if (raw === "none") {
    return "None";
  }
  if (raw === "lax") {
    return "Lax";
  }
  return "Strict";
}

export function getAccessTtlSeconds(env: WorkerEnv): number {
  const parsed = Number.parseInt(env.ACCESS_TOKEN_TTL_SECONDS ?? "900", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 900;
}

export function getRefreshTtlSeconds(env: WorkerEnv): number {
  const parsed = Number.parseInt(env.REFRESH_TOKEN_TTL_SECONDS ?? "604800", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 604_800;
}

/** Reads the incoming `access_token` cookie. */
export function readAccessCookie(c: Context<AppBindings>): string | undefined {
  return getCookie(c, ACCESS_COOKIE_NAME);
}

/** Reads the incoming `refresh_token` cookie. */
export function readRefreshCookie(c: Context<AppBindings>): string | undefined {
  return getCookie(c, REFRESH_COOKIE_NAME);
}

/** Sets only the short-lived HttpOnly access cookie (used when username changes). */
export function writeAccessCookie(c: Context<AppBindings>, accessToken: string): void {
  const sameSite = resolveSameSite(c.env);
  setCookie(c, ACCESS_COOKIE_NAME, accessToken, {
    httpOnly: true,
    secure: true,
    sameSite,
    path: "/",
    maxAge: getAccessTtlSeconds(c.env),
  });
}

/** Sets both the HttpOnly access token and `/api/auth`-scoped rotating refresh token cookies. */
export function writeAuthCookies(
  c: Context<AppBindings>,
  accessToken: string,
  refreshToken: string,
): void {
  const sameSite = resolveSameSite(c.env);
  writeAccessCookie(c, accessToken);
  setCookie(c, REFRESH_COOKIE_NAME, refreshToken, {
    httpOnly: true,
    secure: true,
    sameSite,
    path: "/api/auth",
    maxAge: getRefreshTtlSeconds(c.env),
  });
}

/** Clears both authentication cookies with matching attributes so browsers reliably evict them. */
export function clearAuthCookies(c: Context<AppBindings>): void {
  const sameSite = resolveSameSite(c.env);
  deleteCookie(c, ACCESS_COOKIE_NAME, { httpOnly: true, secure: true, sameSite, path: "/" });
  deleteCookie(c, REFRESH_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite,
    path: "/api/auth",
  });
}
