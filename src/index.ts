import { Hono } from "hono";
import { createAdminRoutes } from "./routes/admin.js";
import { createAnalyticsRoutes } from "./routes/analytics.js";
import { createAuthRoutes } from "./routes/auth.js";
import { createFeedRoutes } from "./routes/feeds.js";
import { createGamificationRoutes } from "./routes/gamification.js";
import { createGoogleAuthRoutes } from "./routes/google-auth.js";
import { createInviteRoutes } from "./routes/invites.js";
import { createMediaRoutes } from "./routes/media.js";
import { createNotificationRoutes } from "./routes/notifications.js";
import { createPostRoutes } from "./routes/posts.js";
import { createReportRoutes } from "./routes/reports.js";
import { createSearchRoutes } from "./routes/search.js";
import { createUserRoutes } from "./routes/users.js";
import type { AppBindings } from "./types.js";

/**
 * Vichar Native Cloudflare Workers API (`vichar-api`).
 *
 * Security controls applied globally:
 * - Strict security response headers (CSP, X-Content-Type-Options, Frame-Options, Referrer-Policy).
 * - Whitelisted CORS origins with credentials (`CORS_ORIGIN`).
 * - CSRF Origin / Referer / `Sec-Fetch-Site` guard on all state-changing HTTP methods.
 * - D1-backed per-IP rate limiting on authentication & email OTP routes.
 * - Direct TLS Gmail SMTPS (`smtp.gmail.com:465`) over `cloudflare:sockets` (no Brevo needed).
 */

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function parseAllowedOrigins(raw: string | undefined): string[] {
  return (raw ?? "https://vichar.vichar-app.workers.dev")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function extractRefererOrigin(referer: string | undefined): string | null {
  if (!referer) return null;
  try {
    return new URL(referer).origin;
  } catch {
    return null;
  }
}

const app = new Hono<AppBindings>();

// 1. Security headers + CORS preflight handling
app.use("*", async (c, next) => {
  const allowedOrigins = parseAllowedOrigins(c.env.CORS_ORIGIN);
  const reqOrigin = c.req.header("origin");
  const isAllowedOrigin = reqOrigin !== undefined && allowedOrigins.includes(reqOrigin);

  if (c.req.method === "OPTIONS") {
    const headers = new Headers({
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "600",
      Vary: "Origin",
    });
    if (isAllowedOrigin) {
      headers.set("Access-Control-Allow-Origin", reqOrigin);
      headers.set("Access-Control-Allow-Credentials", "true");
    }
    return new Response(null, { status: 204, headers });
  }

  // CSRF Origin Guard for all state-changing routes.
  if (STATE_CHANGING_METHODS.has(c.req.method)) {
    const refererOrigin = extractRefererOrigin(c.req.header("referer"));
    const fetchSite = c.req.header("sec-fetch-site")?.toLowerCase();
    const requestHostOrigin = new URL(c.req.url).origin;
    const effectiveOrigin = reqOrigin ?? refererOrigin;

    if (effectiveOrigin !== null) {
      if (effectiveOrigin !== requestHostOrigin && !allowedOrigins.includes(effectiveOrigin)) {
        return c.json({ error: "Cross-site request blocked." }, 403);
      }
    } else if (fetchSite === "cross-site") {
      return c.json({ error: "Cross-site request blocked." }, 403);
    }
  }

  await next();

  // Attach strict security + CORS headers to every response.
  c.res.headers.set("X-Content-Type-Options", "nosniff");
  c.res.headers.set("X-Frame-Options", "DENY");
  c.res.headers.set("Referrer-Policy", "no-referrer");
  c.res.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (!c.res.headers.has("Content-Security-Policy")) {
    c.res.headers.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  }
  if (isAllowedOrigin) {
    c.res.headers.set("Access-Control-Allow-Origin", reqOrigin);
    c.res.headers.set("Access-Control-Allow-Credentials", "true");
    c.res.headers.append("Vary", "Origin");
  }
});

// 2. Health probe (verifies Worker isolate + D1 connectivity)
app.get("/health", async (c) => {
  await c.env.DB.prepare("SELECT 1 AS ok").first();
  return c.json({ ok: true, runtime: "cloudflare-workers", db: "d1" });
});

// 3. Domain API route mounts (100% contract parity with open-vichar-frontend)
app.route("/api/auth/google", createGoogleAuthRoutes());
app.route("/api/auth", createAuthRoutes());
app.route("/api/posts", createPostRoutes());
app.route("/api/feeds", createFeedRoutes());
app.route("/api/users", createUserRoutes());
app.route("/api", createMediaRoutes());
app.route("/api/search", createSearchRoutes());
app.route("/api/notifications", createNotificationRoutes());
app.route("/api/reports", createReportRoutes());
app.route("/api/analytics", createAnalyticsRoutes());
app.route("/api/gamification", createGamificationRoutes());
app.route("/api/invites", createInviteRoutes());
app.route("/api/admin", createAdminRoutes());

app.notFound((c) => c.json({ error: "Endpoint not found." }, 404));

app.onError((err, c) => {
  console.error("Unhandled API error:", err);
  return c.json({ error: "Internal server error." }, 500);
});

export default app;
