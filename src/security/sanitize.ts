import { z } from "zod";
import { ALL_PERMISSIONS } from "./permissions.js";

/** Maximum character length enforced strictly on posts and nested comments. */
export const MAX_POST_LENGTH = 512;
export const MAX_COMMENT_LENGTH = 512;
export const MAX_COMMENT_DEPTH = 8;

/** Maximum allowed uploaded avatar/cover image size (2 MiB). */
export const MAX_IMAGE_BYTES = 2 * 1024 * 1024;

export type AllowedImageContentType = "image/png" | "image/jpeg" | "image/webp";

/**
 * Sanitizes user-supplied plain text by normalizing line endings, stripping invisible
 * ASCII control characters, removing HTML tags, and escaping stray angle brackets.
 */
export function sanitizePlainText(input: string): string {
  const normalized = input.replace(/\r\n?/g, "\n");
  let cleaned = "";
  for (let i = 0; i < normalized.length; i += 1) {
    const code = normalized.charCodeAt(i);
    if (code === 9 || code === 10 || (code >= 32 && code !== 127)) {
      cleaned += normalized[i] ?? "";
    }
  }
  return cleaned
    .replace(/<\/?[a-zA-Z!?][^>]*>/g, "")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

/** Extracts up to 10 unique lowercase `@username` mentions from a post or reply body. */
export function extractMentionedUsernames(text: string): string[] {
  const regex = /(?:^|[^a-zA-Z0-9_])@([a-zA-Z0-9_]{3,30})\b/g;
  const found = new Set<string>();
  for (const match of text.matchAll(regex)) {
    const handle = match[1]?.toLowerCase();
    if (handle) {
      found.add(handle);
      if (found.size >= 10) {
        break;
      }
    }
  }
  return Array.from(found);
}

/** Extracts up to 8 unique lowercase `#hashtags` (2-32 chars, starting with a letter) from text. */
export function extractHashtags(text: string): string[] {
  const regex = /(?:^|[^a-zA-Z0-9_])#([a-zA-Z][a-zA-Z0-9_]{1,31})\b/g;
  const found = new Set<string>();
  for (const match of text.matchAll(regex)) {
    const tag = match[1]?.toLowerCase();
    if (tag) {
      found.add(tag);
      if (found.size >= 8) {
        break;
      }
    }
  }
  return Array.from(found);
}

/**
 * Inspects binary magic bytes to ensure uploaded images are strictly PNG, JPEG, or WebP.
 * Blocks disguised HTML, SVG, or script uploads regardless of claimed Content-Type.
 */
export function detectImageContentType(bytes: Uint8Array): AllowedImageContentType | null {
  if (bytes.length < 12) {
    return null;
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  // WebP: RIFF....WEBP
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

function isValidDobString(raw: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (match === null) {
    return false;
  }
  const year = Number.parseInt(match[1] ?? "", 10);
  const month = Number.parseInt(match[2] ?? "", 10);
  const day = Number.parseInt(match[3] ?? "", 10);
  if (year < 1900 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    return false;
  }
  return parsed.getTime() <= Date.now();
}

function normalizeWebsiteUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed === "") {
    return null;
  }
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return "__INVALID__";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "__INVALID__";
  }
  if (!parsed.hostname.includes(".") && parsed.hostname !== "localhost") {
    return "__INVALID__";
  }
  return parsed.toString().replace(/\/$/, "");
}

// ---------------------------------------------------------------------------
// Shared Zod Request Validation Schemas
// ---------------------------------------------------------------------------

export const usernameSchema = z
  .string()
  .trim()
  .min(3, "Username must be at least 3 characters.")
  .max(30, "Username must be at most 30 characters.")
  .regex(/^[a-zA-Z0-9_]+$/, "Username may only contain letters, numbers, and underscores.");

export const strongPasswordSchema = z
  .string()
  .min(12, "Password must be at least 12 characters.")
  .max(128, "Password must be at most 128 characters.")
  .regex(/[a-z]/, "Password must include at least one lowercase letter.")
  .regex(/[A-Z]/, "Password must include at least one uppercase letter.")
  .regex(/[0-9]/, "Password must include at least one number.")
  .regex(/[^a-zA-Z0-9]/, "Password must include at least one special character.");

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(120, "Email must be at most 120 characters.")
  .pipe(z.email("Please enter a valid email address."));

export const sixDigitCodeSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, "Verification code must be 6 digits.");

export const registerBodySchema = z
  .object({
    username: usernameSchema,
    password: strongPasswordSchema,
    displayName: z.string().trim().min(1).max(60).optional(),
    bio: z.string().trim().max(240).optional(),
    email: z
      .union([z.literal(""), emailSchema])
      .transform((val) => (val === "" ? undefined : val))
      .optional(),
    turnstileToken: z.string().trim().max(2048).optional(),
  })
  .strict();

export const loginBodySchema = z
  .object({
    username: usernameSchema,
    password: z.string().min(1, "Password is required.").max(128),
    turnstileToken: z.string().trim().max(2048).optional(),
  })
  .strict();

export const requestEmailVerificationBodySchema = z.object({ email: emailSchema }).strict();
export const verifyEmailBodySchema = z.object({ code: sixDigitCodeSchema }).strict();
export const forgotPasswordBodySchema = z
  .object({
    email: emailSchema,
    turnstileToken: z.string().trim().max(2048).optional(),
  })
  .strict();
export const resetPasswordBodySchema = z
  .object({
    email: emailSchema,
    code: sixDigitCodeSchema,
    newPassword: strongPasswordSchema,
  })
  .strict();

export const createPostBodySchema = z
  .object({
    content: z
      .string()
      .transform((raw) => sanitizePlainText(raw))
      .refine((clean) => clean.length >= 1, "Post content cannot be empty.")
      .refine(
        (clean) => clean.length <= MAX_POST_LENGTH,
        `Post content must be at most ${String(MAX_POST_LENGTH)} characters.`,
      ),
    imageUrl: z
      .union([
        z.null(),
        z
          .string()
          .trim()
          .regex(/^\/api\/media\/[a-fA-F0-9]{24}$/, "Invalid uploaded image reference."),
      ])
      .optional(),
    quotedPostId: z.string().trim().min(1).max(64).optional(),
    quotedCommentId: z.string().trim().min(1).max(64).optional(),
  })
  .strict()
  .refine(
    (data) => !(data.quotedPostId && data.quotedCommentId),
    "Specify at most one of quotedPostId or quotedCommentId.",
  );

export const createCommentBodySchema = z
  .object({
    content: z
      .string()
      .transform((raw) => sanitizePlainText(raw))
      .refine((clean) => clean.length >= 1, "Reply cannot be empty.")
      .refine(
        (clean) => clean.length <= MAX_COMMENT_LENGTH,
        `Reply must be at most ${String(MAX_COMMENT_LENGTH)} characters.`,
      ),
    parentCommentId: z.string().trim().min(1).max(64).optional(),
  })
  .strict();

export const updateProfileBodySchema = z
  .object({
    username: usernameSchema.optional(),
    displayName: z
      .string()
      .max(60, "Display name must be at most 60 characters.")
      .transform((raw) => sanitizePlainText(raw))
      .refine((clean) => clean.length >= 1, "Display name cannot be empty.")
      .optional(),
    bio: z
      .string()
      .max(240, "Bio must be at most 240 characters.")
      .transform((raw) => sanitizePlainText(raw))
      .optional(),
    dob: z
      .union([z.null(), z.string().trim()])
      .transform((val) => (val === null || val === "" ? null : val))
      .refine(
        (val) => val === null || isValidDobString(val),
        "Date of birth must be a valid past date in YYYY-MM-DD format.",
      )
      .optional(),
    location: z
      .union([z.null(), z.string().max(80)])
      .transform((val) => {
        if (val === null) return null;
        const clean = sanitizePlainText(val);
        return clean.length > 0 ? clean : null;
      })
      .optional(),
    country: z
      .union([z.null(), z.string().max(80)])
      .transform((val) => {
        if (val === null) return null;
        const clean = sanitizePlainText(val);
        return clean.length > 0 ? clean : null;
      })
      .optional(),
    website: z
      .union([z.null(), z.string().max(200)])
      .transform((val) => (val === null ? null : normalizeWebsiteUrl(val)))
      .refine((val) => val !== "__INVALID__", "Website must be a valid http(s) URL.")
      .optional(),
  })
  .strict();

export const changePasswordBodySchema = z
  .object({
    currentPassword: z.string().min(1, "Current password is required.").max(128),
    newPassword: strongPasswordSchema,
  })
  .strict();

const permissionEnum = z.enum(ALL_PERMISSIONS);

export const createRoleBodySchema = z
  .object({
    slug: z
      .string()
      .trim()
      .toLowerCase()
      .min(2)
      .max(40)
      .regex(/^[a-z0-9_-]+$/, "Role slug may only contain lowercase letters, numbers, - and _."),
    name: z
      .string()
      .max(60)
      .transform((raw) => sanitizePlainText(raw))
      .refine((clean) => clean.length >= 2, "Role name must be at least 2 characters."),
    description: z
      .string()
      .max(200)
      .transform((raw) => sanitizePlainText(raw))
      .optional(),
    permissions: z.array(permissionEnum).min(1, "Select at least one permission.").max(20),
  })
  .strict();

export const updateRoleBodySchema = z
  .object({
    name: z
      .string()
      .max(60)
      .transform((raw) => sanitizePlainText(raw))
      .refine((clean) => clean.length >= 2, "Role name must be at least 2 characters.")
      .optional(),
    description: z
      .string()
      .max(200)
      .transform((raw) => sanitizePlainText(raw))
      .optional(),
    permissions: z.array(permissionEnum).min(1).max(20).optional(),
  })
  .strict();

export const assignUserRolesBodySchema = z
  .object({
    roleIds: z.array(z.string().trim().min(1).max(64)).max(20),
  })
  .strict();

export const suspendUserBodySchema = z
  .object({
    reason: z
      .string()
      .max(200)
      .transform((raw) => sanitizePlainText(raw))
      .optional(),
  })
  .strict();

export const REPORT_REASONS = [
  "spam",
  "harassment",
  "hate",
  "misinformation",
  "impersonation",
  "other",
] as const;

export const createReportBodySchema = z
  .object({
    targetType: z.enum(["post", "comment", "user"]),
    targetId: z.string().trim().min(1, "Target ID is required.").max(64),
    reason: z.enum(REPORT_REASONS),
    details: z
      .string()
      .max(500, "Additional details must be at most 500 characters.")
      .transform((raw) => sanitizePlainText(raw))
      .optional()
      .default(""),
  })
  .strict();

export const resolveReportBodySchema = z
  .object({
    action: z.enum(["dismiss", "resolve", "delete_target", "suspend_target"]),
    note: z
      .string()
      .max(300)
      .transform((raw) => sanitizePlainText(raw))
      .optional(),
  })
  .strict();

export const deleteAccountBodySchema = z
  .object({
    confirmUsername: z.string().trim().min(1, "Please type your username to confirm.").max(40),
    password: z.string().max(128).optional(),
  })
  .strict();

export const setFeaturedWeekBodySchema = z
  .object({
    postId: z.string().trim().min(1, "Post ID is required.").max(64),
  })
  .strict();
