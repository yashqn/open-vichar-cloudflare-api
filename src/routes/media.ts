import { Hono } from "hono";
import { toPublicUser, type UserRow } from "../db/queries.js";
import { requireAuth, resolveUserAuthorization } from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { detectImageContentType, MAX_IMAGE_BYTES } from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Extracts internal media ID from `/api/media/<id>` URL for safe orphan cleanup. */
function extractMediaId(url: string | null | undefined): string | null {
  if (!url) return null;
  const match = /^\/api\/media\/([a-fA-F0-9]{24})$/.exec(url);
  return match?.[1] ?? null;
}

/** Registers profile avatar/cover upload & removal routes plus public immutable media delivery. */
export function createMediaRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  const registerUpload = (kind: "avatar" | "cover") => {
    const col = kind === "avatar" ? "avatar_url" : "cover_url";

    app.post(`/users/me/${kind}`, requireAuth, async (c) => {
      const authUser = c.get("authUser")!;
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
      await c.env.DB.prepare(
        "INSERT INTO media (id, owner_id, kind, content_type, size, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
        .bind(mediaId, authUser.id, kind, contentType, bytes.byteLength, bytes, nowIso)
        .run();

      const nextUrl = `/api/media/${mediaId}`;
      const previousId = extractMediaId(kind === "avatar" ? existing.avatar_url : existing.cover_url);

      await c.env.DB.prepare(`UPDATE users SET ${col} = ?, updated_at = ? WHERE id = ?`)
        .bind(nextUrl, nowIso, authUser.id)
        .run();

      if (previousId !== null) {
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

  // Immutable binary image delivery with nosniff security header.
  app.get("/media/:id", async (c) => {
    const id = c.req.param("id");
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
