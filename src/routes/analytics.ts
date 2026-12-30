import { Hono } from "hono";
import { enforceRateLimit } from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { detectCountryFromRequest } from "../security/geo.js";
import type { AppBindings } from "../types.js";

const SEARCH_ENGINE_HOSTS = [
  "google.",
  "bing.com",
  "duckduckgo.com",
  "yahoo.com",
  "ecosia.org",
  "yandex.",
  "baidu.com",
  "perplexity.ai",
  "search.brave.com",
];

const SOCIAL_HOSTS = [
  "t.co",
  "x.com",
  "twitter.com",
  "whatsapp.com",
  "wa.me",
  "instagram.com",
  "threads.net",
  "facebook.com",
  "fb.com",
  "linkedin.com",
  "reddit.com",
  "telegram.org",
  "t.me",
  "youtube.com",
  "youtu.be",
  "discord.com",
  "bsky.app",
  "mastodon.",
];

const OWN_HOSTS = new Set([
  "open-vichar.pages.dev",
  "open-vichar.vichar-app.workers.dev",
  "open-vichar-admin.pages.dev",
  "localhost",
  "127.0.0.1",
]);

function classifyReferrer(referrerRaw: string | undefined): {
  source: "Direct" | "Search Engines" | "Social & Shares" | "Referrals";
  referrerHost: string | null;
} {
  if (!referrerRaw || referrerRaw.trim().length === 0) {
    return { source: "Direct", referrerHost: null };
  }
  try {
    const parsed = new URL(referrerRaw.trim());
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (host.length === 0 || OWN_HOSTS.has(host)) {
      return { source: "Direct", referrerHost: null };
    }
    if (SEARCH_ENGINE_HOSTS.some((h) => host === h || host.includes(h))) {
      return { source: "Search Engines", referrerHost: host };
    }
    if (SOCIAL_HOSTS.some((h) => host === h || host.endsWith(`.${h}`) || host.includes(h))) {
      return { source: "Social & Shares", referrerHost: host };
    }
    return { source: "Referrals", referrerHost: host };
  } catch {
    return { source: "Direct", referrerHost: null };
  }
}

function sanitizePath(raw: unknown): string {
  if (typeof raw !== "string") {
    return "/";
  }
  const clean = raw.trim().split("?")[0]?.split("#")[0] ?? "/";
  if (!clean.startsWith("/")) {
    return "/";
  }
  const collapsed = clean.replace(/\/+/g, "/").slice(0, 140);
  return collapsed.length > 1 && collapsed.endsWith("/") ? collapsed.slice(0, -1) : collapsed;
}

/** Public analytics config (`GET /api/analytics/config`) and lightweight pageview ingestion (`POST /api/analytics/event`). */
export function createAnalyticsRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.get("/config", async (c) => {
    const row = await c.env.DB.prepare(
      "SELECT value FROM platform_settings WHERE key = 'ga4_measurement_id'",
    ).first<{ value: string | null }>();
    const measurementId = (row?.value ?? c.env.GA4_MEASUREMENT_ID ?? "").trim() || null;
    c.header("Cache-Control", "public, max-age=60");
    return c.json({ measurementId });
  });

  app.post("/event", async (c) => {
    if (!(await enforceRateLimit(c, "analytics:event", 90, 60))) {
      return c.json({ ok: true, throttled: true }, 202);
    }

    const body = (await c.req.json().catch(() => null)) as {
      path?: unknown;
      referrer?: unknown;
      sessionId?: unknown;
      deviceType?: unknown;
    } | null;

    const path = sanitizePath(body?.path);
    const referrer = typeof body?.referrer === "string" ? body.referrer.slice(0, 500) : undefined;
    const rawSession =
      typeof body?.sessionId === "string"
        ? body.sessionId.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48)
        : "";
    const sessionId = rawSession.length >= 6 ? rawSession : generateId();

    const rawDevice = typeof body?.deviceType === "string" ? body.deviceType.toLowerCase() : "";
    const deviceType =
      rawDevice === "mobile" || rawDevice === "tablet" || rawDevice === "desktop"
        ? rawDevice
        : "desktop";

    const { source, referrerHost } = classifyReferrer(referrer);
    const country = detectCountryFromRequest(c.req.raw) ?? "Unknown";
    const nowIso = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO analytics_events (id, session_id, path, source, referrer_host, country, device_type, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(generateId(), sessionId, path, source, referrerHost, country, deviceType, nowIso)
      .run();

    // Opportunistically prune events older than 90 days (~1% of beacons) to keep D1 lean.
    if (Math.random() < 0.01) {
      const cutoff = new Date(Date.now() - 90 * 86_400_000).toISOString();
      const prune = c.env.DB.prepare("DELETE FROM analytics_events WHERE created_at < ?")
        .bind(cutoff)
        .run()
        .catch(() => undefined);
      try {
        c.executionCtx.waitUntil(prune);
      } catch {
        void prune;
      }
    }

    return c.json({ ok: true }, 202);
  });

  return app;
}
