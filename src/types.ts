import type { Permission } from "./security/permissions.js";

/** Cloudflare Worker environment bindings and secrets for `open-vichar-api`. */
export interface WorkerEnv {
  DB: D1Database;
  /** Optional Cloudflare R2 bucket for binary avatar/cover media (falls back cleanly to D1). */
  MEDIA_BUCKET?: R2Bucket;
  CORS_ORIGIN?: string;
  COOKIE_SAME_SITE?: string;
  ADMIN_USERNAMES?: string;
  JWT_ACCESS_SECRET: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  SMTP_HOST?: string;
  SMTP_PORT?: string;
  SMTP_USER?: string;
  SMTP_PASS?: string;
  EMAIL_FROM?: string;
  BREVO_API_KEY?: string;
  RESEND_API_KEY?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  /** Cloudflare Turnstile public sitekey, secret key, and allowed production hostnames. */
  TURNSTILE_SITEKEY?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_HOSTNAMES?: string;
  /** Optional Google Analytics 4 (GA4) Measurement ID & Data API service account secrets. */
  GA4_MEASUREMENT_ID?: string;
  GA4_PROPERTY_ID?: string;
  GA4_CLIENT_EMAIL?: string;
  GA4_PRIVATE_KEY?: string;
}

/** Verified JWT payload stored on request context after cookie verification. */
export interface AuthUser {
  id: string;
  username: string;
  /** Live verification status loaded from D1 in `requireAuth`. */
  isVerified?: boolean;
}

/** Compact role descriptor returned on user payloads. */
export interface RoleSummary {
  id: string;
  slug: string;
  name: string;
}

/** Live database-resolved RBAC state attached to authenticated admin requests. */
export interface ResolvedAuthz {
  userId: string;
  username: string;
  suspended: boolean;
  roles: RoleSummary[];
  permissions: Permission[];
  isAdmin: boolean;
}

/** Hono context variables available across route handlers. */
export interface AppVariables {
  authUser: AuthUser | null;
  authz: ResolvedAuthz | null;
}

export type AppBindings = {
  Bindings: WorkerEnv;
  Variables: AppVariables;
};
