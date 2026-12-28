import { Hono } from "hono";
import { enforceRateLimit, requireAuth } from "../security/auth-middleware.js";
import { generateId } from "../security/crypto.js";
import { createReportBodySchema } from "../security/sanitize.js";
import type { AppBindings } from "../types.js";

/** Registers community content & user reporting endpoint (`POST /api/reports`). */
export function createReportRoutes(): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.post("/", requireAuth, async (c) => {
    const authUser = c.get("authUser")!;
    if (!(await enforceRateLimit(c, "write:report", 10, 3600, authUser.id))) {
      return c.json({ error: "Too many reports submitted recently. Please try again later." }, 429);
    }

    const body: unknown = await c.req.json().catch(() => null);
    const parsed = createReportBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Validation failed.", details: parsed.error.issues.map((i) => i.message) },
        400,
      );
    }

    const { targetType, targetId, reason, details } = parsed.data;
    let targetAuthorId: string | null = null;

    if (targetType === "post") {
      const post = await c.env.DB.prepare("SELECT id, author_id FROM posts WHERE id = ?")
        .bind(targetId)
        .first<{ id: string; author_id: string }>();
      if (post === null) {
        return c.json({ error: "Reported post not found." }, 404);
      }
      if (post.author_id === authUser.id) {
        return c.json({ error: "You cannot report your own post." }, 400);
      }
      targetAuthorId = post.author_id;
    } else if (targetType === "comment") {
      const comment = await c.env.DB.prepare("SELECT id, author_id FROM comments WHERE id = ?")
        .bind(targetId)
        .first<{ id: string; author_id: string }>();
      if (comment === null) {
        return c.json({ error: "Reported reply not found." }, 404);
      }
      if (comment.author_id === authUser.id) {
        return c.json({ error: "You cannot report your own reply." }, 400);
      }
      targetAuthorId = comment.author_id;
    } else {
      const user = await c.env.DB.prepare("SELECT id FROM users WHERE id = ?")
        .bind(targetId)
        .first<{ id: string }>();
      if (user === null) {
        return c.json({ error: "Reported user not found." }, 404);
      }
      if (user.id === authUser.id) {
        return c.json({ error: "You cannot report your own account." }, 400);
      }
      targetAuthorId = user.id;
    }

    // Deduplicate open reports from the same reporter for the same target.
    const existing = await c.env.DB.prepare(
      `SELECT id FROM reports
       WHERE reporter_id = ? AND target_type = ? AND target_id = ? AND status = 'open'
       LIMIT 1`,
    )
      .bind(authUser.id, targetType, targetId)
      .first<{ id: string }>();
    if (existing !== null) {
      return c.json({
        ok: true,
        duplicate: true,
        reportId: existing.id,
        message: "You have already reported this item. Our moderation team will review it.",
      });
    }

    const reportId = generateId();
    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      `INSERT INTO reports (id, reporter_id, target_type, target_id, target_author_id, reason, details, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)`,
    )
      .bind(reportId, authUser.id, targetType, targetId, targetAuthorId, reason, details, nowIso)
      .run();

    return c.json(
      {
        ok: true,
        reportId,
        message: "Thank you. Your report has been submitted to Open Vichar moderators.",
      },
      201,
    );
  });

  return app;
}
