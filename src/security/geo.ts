/**
 * Edge IP geolocation helper for determining a user's `Account based in` country.
 *
 * On Cloudflare Workers, `request.cf.country` and `CF-IPCountry` are populated
 * automatically at the edge from the client's IP address with zero external lookups.
 */

const regionNames =
  typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null;

/** Converts a 2-letter ISO-3166-1 alpha-2 country code (e.g. `"IN"`) into `"India"`. */
export function countryCodeToName(rawCode: unknown): string | null {
  if (typeof rawCode !== "string") {
    return null;
  }
  const code = rawCode.trim().toUpperCase();
  // Exclude Cloudflare sentinel codes ("XX" = unknown, "T1" = Tor exit node).
  if (!/^[A-Z]{2}$/.test(code) || code === "XX" || code === "T1") {
    return null;
  }
  if (regionNames !== null) {
    try {
      const display = regionNames.of(code);
      if (typeof display === "string" && display.trim().length > 0) {
        return display.trim();
      }
    } catch {
      // Fallback to ISO code if runtime lacks locale data for a region.
    }
  }
  return code;
}

/** Detects the user's country name directly from the incoming Cloudflare edge request IP metadata. */
export function detectCountryFromRequest(req: Request): string | null {
  const cfCountry = (req as Request & { cf?: { country?: unknown } }).cf?.country;
  const fromCf = countryCodeToName(cfCountry);
  if (fromCf !== null) {
    return fromCf;
  }
  const headerCode =
    req.headers.get("cf-ipcountry") ??
    req.headers.get("x-vercel-ip-country") ??
    req.headers.get("x-country-code");
  return countryCodeToName(headerCode);
}
