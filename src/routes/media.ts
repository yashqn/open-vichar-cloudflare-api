import { Hono } from "hono";
import { z } from "zod";
import { toPublicUser, type UserRow } from "../db/queries.js";
import { enforceRateLimit, requireAuth, resolveUserAuthorization } from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { resolveUserAbilities } from "../security/gamification.js";
import { detectImageContentType, MAX_IMAGE_BYTES } from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Extracts internal media ID from `/api/media/<id>` URL for safe orphan cleanup. */
function extractMediaId(url: string | null | undefined): string | null {
  if (!url) return null;
  const match = /^\/api\/media\/([a-fA-F0-9]{24})$/.exec(url);
  return match?.[1] ?? null;
}

const AVATAR_PERSONA_IDS = [
  "sage",
  "stargazer",
  "owl",
  "phoenix",
  "fox",
  "whale",
  "crane",
  "tiger",
  "banyan",
  "peacock",
  "cat",
  "lantern",
] as const;

const setAvatarPersonaBodySchema = z
  .object({
    personaId: z.union([z.null(), z.enum(AVATAR_PERSONA_IDS)]),
  })
  .strict();

function r2MediaKey(mediaId: string): string {
  return `media/${mediaId}`;
}

/**
 * Registers profile avatar/cover upload & removal routes plus public immutable media delivery.
 *
 * Dual-mode storage:
 * - When Cloudflare R2 (`env.MEDIA_BUCKET`) is bound, new uploads write to R2 and reads serve
 *   directly from R2 with automatic fallback to D1 `media` rows for zero-downtime migration.
 * - When R2 is not yet enabled on the account, uploads store cleanly in D1 `media`.
 */
export function createMediaRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  const registerUpload = (kind: "avatar" | "cover") => {
    const col = kind === "avatar" ? "avatar_url" : "cover_url";

    app.post(`/users/me/${kind}`, requireAuth, async (c) => {
      const authUser = c.get("authUser")!;
      const abilities = await resolveUserAbilities(
        c.env.DB,
        authUser.id,
        authUser.isVerified === true,
      );
      if (kind === "avatar" && !abilities.canUploadAvatar) {
        return c.json(
          {
            error:
              "Profile pictures are unlocked for Verified accounts or members with the Portrait Bearer badge (verify your email or publish 3 Vichars & reach Level 2 in Quests).",
            code: "AVATAR_LOCKED",
          },
          403,
        );
      }
      if (kind === "cover" && !abilities.canUploadCover) {
        return c.json(
          {
            error:
              "Cover pictures are unlocked for Verified accounts or members with the Canvas Weaver badge (reach Level 3 with 5 Vichars & 5 Replies in Quests).",
            code: "COVER_LOCKED",
          },
          403,
        );
      }
      if (!(await enforceRateLimit(c, "write:media", 10, 3600, authUser.id))) {
        return c.json({ error: "Too many image uploads. Please try again later." }, 429);
      }
      let bytes: Uint8Array;
      try {
        const form = await c.req.formData();
        const file = form.get("file");
        if (!(file instanceof File)) {
          return c.json({ error: "Image file is required." }, 400);
        }
        if (file.size > MAX_IMAGE_BYTES) {
          return c.json({ error: "Image must be 2 MiB or smaller." }, 413);
        }
        bytes = new Uint8Array(await file.arrayBuffer());
      } catch {
        return c.json(
          { error: "Invalid multipart upload. Send a single PNG, JPEG, or WebP image (max 2 MiB)." },
          400,
        );
      }

      const contentType = detectImageContentType(bytes);
      if (contentType === null) {
        return c.json(
          { error: "Unsupported image format. Only PNG, JPEG, and WebP images are allowed." },
          400,
        );
      }

      const existing = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
        .bind(authUser.id)
        .first<UserRow>();
      if (existing === null) {
        return c.json({ error: "User not found." }, 404);
      }

      const mediaId = generateId();
      const nowIso = new Date().toISOString();

      if (c.env.MEDIA_BUCKET !== undefined) {
        await c.env.MEDIA_BUCKET.put(r2MediaKey(mediaId), bytes, {
          httpMetadata: { contentType },
          customMetadata: { ownerId: authUser.id, kind, uploadedAt: nowIso },
        });
      } else {
        await c.env.DB.prepare(
          "INSERT INTO media (id, owner_id, kind, content_type, size, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
          .bind(mediaId, authUser.id, kind, contentType, bytes.byteLength, bytes, nowIso)
          .run();
      }

      const nextUrl = `/api/media/${mediaId}`;
      const previousId = extractMediaId(kind === "avatar" ? existing.avatar_url : existing.cover_url);

      await c.env.DB.prepare(`UPDATE users SET ${col} = ?, updated_at = ? WHERE id = ?`)
        .bind(nextUrl, nowIso, authUser.id)
        .run();

      if (previousId !== null) {
        if (c.env.MEDIA_BUCKET !== undefined) {
          await c.env.MEDIA_BUCKET.delete(r2MediaKey(previousId)).catch(() => undefined);
        }
        await c.env.DB.prepare("DELETE FROM media WHERE id = ? AND owner_id = ?")
          .bind(previousId, authUser.id)
          .run();
      }

      const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
        .bind(authUser.id)
        .first<UserRow>();
      const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
      return c.json({
        user: toPublicUser(updated ?? existing, undefined, {
          includePrivateEmail: true,
          roles: authz?.roles ?? [],
          permissions: authz?.permissions ?? [],
        }),
      });
    });

    app.delete(`/users/me/${kind}`, requireAuth, async (c) => {
      const authUser = c.get("authUser")!;
      const existing = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
        .bind(authUser.id)
        .first<UserRow>();
      if (existing === null) {
        return c.json({ error: "User not found." }, 404);
      }

      const previousId = extractMediaId(kind === "avatar" ? existing.avatar_url : existing.cover_url);
      await c.env.DB.prepare(`UPDATE users SET ${col} = NULL, updated_at = ? WHERE id = ?`)
        .bind(new Date().toISOString(), authUser.id)
        .run();

      if (previousId !== null) {
        if (c.env.MEDIA_BUCKET !== undefined) {
          await c.env.MEDIA_BUCKET.delete(r2MediaKey(previousId)).catch(() => undefined);
        }
        await c.env.DB.prepare("DELETE FROM media WHERE id = ? AND owner_id = ?")
          .bind(previousId, authUser.id)
          .run();
      }

      const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
        .bind(authUser.id)
        .first<UserRow>();
      const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
      return c.json({
        user: toPublicUser(updated ?? existing, undefined, {
          includePrivateEmail: true,
          roles: authz?.roles ?? [],
          permissions: authz?.permissions ?? [],
        }),
      });
    });
  };

  registerUpload("avatar");
  registerUpload("cover");

  // Allows ANY authenticated user (including unverified members) to select a Vcharr Avatar Persona
  // or revert to their automatic handle-derived persona (`personaId: null`).
  app.put("/users/me/avatar-persona", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    if (!(await enforceRateLimit(c, "write:persona", 30, 3600, authUser.id))) {
      return c.json({ error: "Too many avatar persona changes. Please wait a moment." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = setAvatarPersonaBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const existing = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    if (existing === null) {
      return c.json({ error: "User not found." }, 404);
    }

    const nextAvatarUrl =
      parsed.data.personaId !== null ? `persona:${parsed.data.personaId}` : null;
    const previousId = extractMediaId(existing.avatar_url);

    await c.env.DB.prepare("UPDATE users SET avatar_url = ?, updated_at = ? WHERE id = ?")
      .bind(nextAvatarUrl, new Date().toISOString(), authUser.id)
      .run();

    if (previousId !== null) {
      if (c.env.MEDIA_BUCKET !== undefined) {
        await c.env.MEDIA_BUCKET.delete(r2MediaKey(previousId)).catch(() => undefined);
      }
      await c.env.DB.prepare("DELETE FROM media WHERE id = ? AND owner_id = ?")
        .bind(previousId, authUser.id)
        .run();
    }

    const updated = await c.env.DB.prepare("SELECT * FROM users WHERE id = ?")
      .bind(authUser.id)
      .first<UserRow>();
    const authz = await resolveUserAuthorization(c.env.DB, authUser.id);
    return c.json({
      user: toPublicUser(updated ?? existing, undefined, {
        includePrivateEmail: true,
        roles: authz?.roles ?? [],
        permissions: authz?.permissions ?? [],
      }),
    });
  });

  // Immutable binary image delivery (R2 first when bound, transparent fallback to D1).
  app.get("/media/:id", async (c) => {
    const id = c.req.param("id");
    if (!/^[a-fA-F0-9]{24}$/.test(id)) {
      return c.json({ error: "Image not found." }, 404);
    }

    if (c.env.MEDIA_BUCKET !== undefined) {
      const object = await c.env.MEDIA_BUCKET.get(r2MediaKey(id));
      if (object !== null) {
        return new Response(object.body, {
          status: 200,
          headers: {
            "Content-Type": object.httpMetadata?.contentType ?? "application/octet-stream",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "public, max-age=31536000, immutable",
          },
        });
      }
    }

    const row = await c.env.DB.prepare("SELECT content_type, data FROM media WHERE id = ?")
      .bind(id)
      .first<{ content_type: string; data: number[] | ArrayBuffer | Uint8Array }>();
    if (row === null) {
      return c.json({ error: "Image not found." }, 404);
    }

    const bodyBytes =
      row.data instanceof Uint8Array
        ? row.data
        : row.data instanceof ArrayBuffer
          ? new Uint8Array(row.data)
          : new Uint8Array(row.data);

    return new Response(bodyBytes, {
      status: 200,
      headers: {
        "Content-Type": row.content_type,
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "public, max-age=31536000, immutable",
      },
    });
  });

  return app;
}
