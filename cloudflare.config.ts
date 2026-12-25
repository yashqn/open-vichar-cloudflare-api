import { bindings, defineConfig, defineWorker } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

/**
 * Cloudflare Worker configuration for the Open Vichar native backend API (`open-vichar-api`).
 * Bound to Cloudflare D1 (`vichar-db`, APAC) and Cloudflare R2 (`open-vichar-media`, APAC)
 * with Workers Logs, 5% sampled Traces, and Issues enabled per production observability best practices.
 */
export const openVicharApiWorker = defineWorker({
  name: "open-vichar-api",
  entrypoint,
  compatibilityDate: "2026-12-24",
  compatibilityFlags: ["nodejs_compat"],
  observability: {
    enabled: true,
    logs: { enabled: true },
    traces: { enabled: true, headSamplingRate: 0.05 },
    issues: { enabled: true },
  },
  env: {
    DB: bindings.d1({
      id: "01988e14-516f-469a-8ba7-a8bd92fa6b8b",
      name: "vichar-db",
    }),
    MEDIA_BUCKET: bindings.r2({
      name: "open-vichar-media",
    }),
    CORS_ORIGIN: bindings.text(
      "https://open-vichar.pages.dev,https://open-vichar.vichar-app.workers.dev,https://open-vichar-admin.pages.dev,https://open-vichar-admin.vichar-app.workers.dev",
    ),
    COOKIE_SAME_SITE: bindings.text("strict"),
    ADMIN_USERNAMES: bindings.text("yash"),
    SMTP_HOST: bindings.text("smtp.gmail.com"),
    SMTP_PORT: bindings.text("465"),
    EMAIL_FROM: bindings.text("Open Vichar <acemnsky@gmail.com>"),
    ACCESS_TOKEN_TTL_SECONDS: bindings.text("900"),
    REFRESH_TOKEN_TTL_SECONDS: bindings.text("604800"),
    TURNSTILE_SITEKEY: bindings.text("0x4AAAAAAHBHGGXbYjfk49A5"),
    TURNSTILE_HOSTNAMES: bindings.text(
      "open-vichar.pages.dev,open-vichar.vichar-app.workers.dev,open-vichar-admin.pages.dev,open-vichar-admin.vichar-app.workers.dev",
    ),
    JWT_ACCESS_SECRET: bindings.secret(),
    SMTP_USER: bindings.secret(),
    SMTP_PASS: bindings.secret(),
    // Optional Google OAuth 2.0 secrets (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`) and
    // Cloudflare Turnstile secret (`TURNSTILE_SECRET`) are attached via `cf workers secrets update`
    // and read from `env` at runtime.
  },
});

export default defineConfig({
  accountId: "28343b3389626c73a6fb722517cdb65d",
  worker: openVicharApiWorker,
});
