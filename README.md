# Open Vichar Cloudflare API (`open-vichar-api`)

Native Cloudflare Workers backend API for the **Open Vichar** microblogging platform, running 100% on the **Cloudflare Free Tier (\$0/month)**.

## Architecture

- **Runtime**: Cloudflare Workers (`open-vichar-api`) + Hono + Zod (`nodejs_compat`, `compatibilityDate: "2026-12-24"`)
- **Database**: Cloudflare D1 (`vichar-db`, APAC — SQLite at the edge, 5 GB free / 5M reads per day / 100k writes per day)
- **Same-Origin Routing**: Invoked directly from the `open-vichar` frontend Worker (`https://open-vichar.vichar-app.workers.dev/api/*`) via a zero-hop Cloudflare Service Binding (`env.API`), keeping auth cookies first-party (`HttpOnly; Secure; SameSite=Strict`) with zero CORS preflight overhead
- **Email Delivery**: Direct TLS SMTPS client over `cloudflare:sockets` to `smtp.gmail.com:465` using `vicharopen@gmail.com` (with optional HTTPS fallback to Brevo or Resend if `BREVO_API_KEY` or `RESEND_API_KEY` is configured)
- **Edge IP Geolocation**: Automatically detects each user's country from Cloudflare's `request.cf.country` / `CF-IPCountry` header for `Account based in`
- **Security**:
  - PBKDF2-SHA256 password hashing (100,000 iterations, constant-time verification)
  - Short-lived HS256 JWT access tokens (`15m`) + rotating SHA-256-hashed refresh tokens (`7d`)
  - CSRF Origin Guard on all mutating routes (`POST`, `PUT`, `PATCH`, `DELETE`)
  - 5-attempt OTP verification lockout + constant-time digest comparison
  - Per-IP sliding-window D1 rate limits on auth and write endpoints
  - Full RBAC Admin Console (`ADMIN_USERNAMES=yash`), blue checkmarks, user suspension, and audit logs

## Common Commands

```bash
# Typecheck
npm run typecheck

# Apply D1 SQL migrations remotely
npx cf d1 raw 01988e14-516f-469a-8ba7-a8bd92fa6b8b --body '{"sql":"..."}'

# Deploy Worker code (preserves existing uploaded secrets)
npx cf deploy

# Deploy Worker with updated secrets (JSON file, delete immediately after!)
npx cf deploy --secrets-file /path/to/secrets.json

# Stream live edge logs
npx wrangler tail open-vichar-api
```

## Required Worker Secrets

Uploaded via `npx cf deploy --secrets-file` (never committed to git):

- `JWT_ACCESS_SECRET` — 48+ byte random hex signing secret
- `SMTP_USER` — Gmail address (`vicharopen@gmail.com`)
- `SMTP_PASS` — 16-character Gmail App Password for `vicharopen@gmail.com`
- `GOOGLE_CLIENT_ID` — Google Cloud OAuth 2.0 Web Client ID (for Sign in / Sign up with Google)
- `GOOGLE_CLIENT_SECRET` — Google Cloud OAuth 2.0 Web Client Secret (Redirect URI: `https://open-vichar.pages.dev/api/auth/google/callback`)
