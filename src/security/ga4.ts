import type { WorkerEnv } from "../types.js";

export interface Ga4DailyRow {
  /** YYYY-MM-DD */
  date: string;
  activeUsers: number;
  pageViews: number;
  sessions: number;
}

export interface Ga4SourceRow {
  source: string;
  sessions: number;
  activeUsers: number;
}

export interface Ga4PageRow {
  path: string;
  views: number;
  users: number;
}

export interface Ga4CountryRow {
  country: string;
  users: number;
  views: number;
}

export interface Ga4ReportResult {
  connected: boolean;
  configured: boolean;
  error?: string;
  activeUsers: number;
  previousActiveUsers: number;
  pageViews: number;
  previousPageViews: number;
  sessions: number;
  engagementRate: number;
  realtimeUsers: number | null;
  daily: Ga4DailyRow[];
  sources: Ga4SourceRow[];
  topPages: Ga4PageRow[];
  topCountries: Ga4CountryRow[];
}

function base64UrlEncode(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const normalized = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z ]+-----/g, "")
    .replace(/-----END [A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

let cachedToken: { token: string; expiresAt: number } | null = null;

/** Exchanges a Web Crypto RS256 Service Account JWT for a Google Analytics Data API access token. */
async function getGoogleAccessToken(clientEmail: string, privateKeyPem: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  if (cachedToken !== null && cachedToken.expiresAt > nowSec + 60) {
    return cachedToken.token;
  }

  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      iss: clientEmail,
      scope: "https://www.googleapis.com/auth/analytics.readonly",
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600,
    }),
  );
  const signingInput = `${header}.${payload}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput),
  );
  const assertion = `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
    signal: AbortSignal.timeout(8000),
  });

  if (!tokenRes.ok) {
    const errText = await tokenRes.text().catch(() => "");
    throw new Error(`Google OAuth token exchange failed (${String(tokenRes.status)}): ${errText.slice(0, 160)}`);
  }

  const data = (await tokenRes.json()) as { access_token?: string; expires_in?: number };
  if (!data.access_token) {
    throw new Error("Google OAuth response did not include an access_token.");
  }

  cachedToken = {
    token: data.access_token,
    expiresAt: nowSec + (data.expires_in ?? 3500),
  };
  return data.access_token;
}

interface Ga4RunReportResponse {
  rows?: {
    dimensionValues?: { value?: string }[];
    metricValues?: { value?: string }[];
  }[];
}

async function runGa4Report(
  propertyId: string,
  accessToken: string,
  body: Record<string, unknown>,
  endpoint: "runReport" | "runRealtimeReport" = "runReport",
): Promise<Ga4RunReportResponse> {
  const url = `https://analyticsdata.googleapis.com/v1beta/properties/${encodeURIComponent(propertyId)}:${endpoint}`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`GA4 ${endpoint} failed (${String(res.status)}): ${text.slice(0, 160)}`);
  }
  return (await res.json()) as Ga4RunReportResponse;
}

function formatGaDate(raw: string): string {
  if (/^\d{8}$/.test(raw)) {
    return `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}`;
  }
  return raw;
}

function parseNum(raw: string | undefined): number {
  const n = Number(raw ?? 0);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Fetches live Google Analytics 4 metrics via GA4 Data API v1beta when
 * `GA4_PROPERTY_ID`, `GA4_CLIENT_EMAIL`, and `GA4_PRIVATE_KEY` secrets are configured.
 */
export async function fetchGa4AnalyticsReport(
  env: WorkerEnv,
  rangeDays: number,
): Promise<Ga4ReportResult> {
  const propertyId = env.GA4_PROPERTY_ID?.trim() ?? "";
  const clientEmail = env.GA4_CLIENT_EMAIL?.trim() ?? "";
  const privateKey = env.GA4_PRIVATE_KEY?.trim() ?? "";

  const configured = propertyId.length > 0 && clientEmail.length > 0 && privateKey.length > 0;
  if (!configured) {
    return {
      connected: false,
      configured: false,
      activeUsers: 0,
      previousActiveUsers: 0,
      pageViews: 0,
      previousPageViews: 0,
      sessions: 0,
      engagementRate: 0,
      realtimeUsers: null,
      daily: [],
      sources: [],
      topPages: [],
      topCountries: [],
    };
  }

  try {
    const accessToken = await getGoogleAccessToken(clientEmail, privateKey);
    const startCurrent = `${String(rangeDays - 1)}daysAgo`;
    const startPrev = `${String(rangeDays * 2 - 1)}daysAgo`;
    const endPrev = `${String(rangeDays)}daysAgo`;

    const [summaryRes, dailyRes, sourcesRes, pagesRes, countriesRes, realtimeRes] =
      await Promise.all([
        runGa4Report(propertyId, accessToken, {
          dateRanges: [
            { startDate: startCurrent, endDate: "today" },
            { startDate: startPrev, endDate: endPrev },
          ],
          metrics: [
            { name: "activeUsers" },
            { name: "screenPageViews" },
            { name: "sessions" },
            { name: "engagementRate" },
          ],
        }),
        runGa4Report(propertyId, accessToken, {
          dateRanges: [{ startDate: startCurrent, endDate: "today" }],
          dimensions: [{ name: "date" }],
          metrics: [{ name: "activeUsers" }, { name: "screenPageViews" }, { name: "sessions" }],
          orderBys: [{ dimension: { dimensionName: "date" } }],
        }),
        runGa4Report(propertyId, accessToken, {
          dateRanges: [{ startDate: startCurrent, endDate: "today" }],
          dimensions: [{ name: "sessionDefaultChannelGroup" }],
          metrics: [{ name: "sessions" }, { name: "activeUsers" }],
          limit: 6,
        }),
        runGa4Report(propertyId, accessToken, {
          dateRanges: [{ startDate: startCurrent, endDate: "today" }],
          dimensions: [{ name: "pagePath" }],
          metrics: [{ name: "screenPageViews" }, { name: "activeUsers" }],
          limit: 8,
        }),
        runGa4Report(propertyId, accessToken, {
          dateRanges: [{ startDate: startCurrent, endDate: "today" }],
          dimensions: [{ name: "country" }],
          metrics: [{ name: "activeUsers" }, { name: "screenPageViews" }],
          limit: 6,
        }),
        runGa4Report(
          propertyId,
          accessToken,
          { metrics: [{ name: "activeUsers" }] },
          "runRealtimeReport",
        ).catch(() => ({ rows: [] }) as Ga4RunReportResponse),
      ]);

    const currentRow = summaryRes.rows?.[0]?.metricValues ?? [];
    const prevRow = summaryRes.rows?.[1]?.metricValues ?? [];

    return {
      connected: true,
      configured: true,
      activeUsers: Math.round(parseNum(currentRow[0]?.value)),
      pageViews: Math.round(parseNum(currentRow[1]?.value)),
      sessions: Math.round(parseNum(currentRow[2]?.value)),
      engagementRate: Math.round(parseNum(currentRow[3]?.value) * 1000) / 10,
      previousActiveUsers: Math.round(parseNum(prevRow[0]?.value)),
      previousPageViews: Math.round(parseNum(prevRow[1]?.value)),
      realtimeUsers: Math.round(parseNum(realtimeRes.rows?.[0]?.metricValues?.[0]?.value)),
      daily: (dailyRes.rows ?? []).map((row) => ({
        date: formatGaDate(row.dimensionValues?.[0]?.value ?? ""),
        activeUsers: Math.round(parseNum(row.metricValues?.[0]?.value)),
        pageViews: Math.round(parseNum(row.metricValues?.[1]?.value)),
        sessions: Math.round(parseNum(row.metricValues?.[2]?.value)),
      })),
      sources: (sourcesRes.rows ?? []).map((row) => ({
        source: row.dimensionValues?.[0]?.value || "Direct",
        sessions: Math.round(parseNum(row.metricValues?.[0]?.value)),
        activeUsers: Math.round(parseNum(row.metricValues?.[1]?.value)),
      })),
      topPages: (pagesRes.rows ?? []).map((row) => ({
        path: row.dimensionValues?.[0]?.value || "/",
        views: Math.round(parseNum(row.metricValues?.[0]?.value)),
        users: Math.round(parseNum(row.metricValues?.[1]?.value)),
      })),
      topCountries: (countriesRes.rows ?? []).map((row) => ({
        country: row.dimensionValues?.[0]?.value || "Unknown",
        users: Math.round(parseNum(row.metricValues?.[0]?.value)),
        views: Math.round(parseNum(row.metricValues?.[1]?.value)),
      })),
    };
  } catch (err: unknown) {
    return {
      connected: false,
      configured: true,
      error: err instanceof Error ? err.message : "Failed to query GA4 Data API.",
      activeUsers: 0,
      previousActiveUsers: 0,
      pageViews: 0,
      previousPageViews: 0,
      sessions: 0,
      engagementRate: 0,
      realtimeUsers: null,
      daily: [],
      sources: [],
      topPages: [],
      topCountries: [],
    };
  }
}
