# Open Vichar Edge Security, Turnstile & Cloudflare WAF Rules

## 1. Cloudflare Turnstile Bot Protection (Active)
- **Widget**: Managed Turnstile widget (`0x4AAAAAAHBHGGXbYjfk49A5`) protecting:
  - `POST /api/auth/register` (`action: "signup"`)
  - `POST /api/auth/login` (`action: "login"`)
  - `POST /api/auth/forgot-password` (`action: "forgot-password"`)
- **Server-Side Siteverify (`src/security/turnstile.ts`)**:
  - Validates `success === true`, exact `action`, and `hostname ∈ TURNSTILE_HOSTNAMES` (`open-vichar.pages.dev`, `open-vichar.vichar-app.workers.dev`, `open-vichar-admin.pages.dev`, `open-vichar-admin.vichar-app.workers.dev`).
  - Fails closed (`403`) on missing, invalid, replayed, or expired tokens.
  - `TURNSTILE_SECRET` is stored strictly in Cloudflare Worker secrets (never in git).

## 2. D1-Backed Sliding-Window Rate Limiting (Active)
- All sensitive authentication and email endpoints enforce per-IP D1 rate limits (`rate_limits` table):
  - `POST /api/auth/register`: 10 / min
  - `POST /api/auth/login`: 10 / min
  - `POST /api/auth/refresh`: 25 / min
  - `POST /api/auth/forgot-password`: 6 / min
  - `POST /api/auth/email/request-verification`: 6 / min
  - `GET /api/auth/google/start` & `/callback`: 20 / min

## 3. Recommended Cloudflare WAF Rules (Custom Domain)
When attaching a custom domain on a Cloudflare Zone (Free plan includes 1 Rate Limiting Rule + 5 Custom WAF Rules):
1. **Rate Limit Rule — Auth Brute-Force Shield**:
   - Expression: `(http.request.uri.path in {"/api/auth/login" "/api/auth/register" "/api/auth/forgot-password"} and http.request.method eq "POST")`
   - Threshold: `20 requests / 10 seconds` per IP → Action: `Block` (10s).
2. **Custom WAF Rule — Block Non-Browser Write Methods Without Origin**:
   - Expression: `(starts_with(http.request.uri.path, "/api/") and http.request.method in {"POST" "PUT" "PATCH" "DELETE"} and not http.request.headers["origin"][0] in {"https://open-vichar.pages.dev" "https://open-vichar-admin.pages.dev"})`
   - Action: `Managed Challenge` or `Block`.

## 4. Cloudflare R2 Media Storage (Active)
- **Bucket**: `open-vichar-media` (`APAC`, Standard storage class), bound as `env.MEDIA_BUCKET` in `cloudflare.config.ts`.
- **Dual-Mode Storage (`src/routes/media.ts`)**:
  - New avatar and cover uploads write directly to R2 under `media/<id>` with validated content types (`image/png`, `image/jpeg`, `image/webp`) and 2 MiB size caps.
  - `GET /api/media/:id` serves directly from R2 (`Cache-Control: public, max-age=31536000, immutable`) with transparent fallback to legacy D1 `media` rows for zero-downtime compatibility.
  - Replacing or removing an avatar/cover cleans up the previous object from both R2 and D1.
