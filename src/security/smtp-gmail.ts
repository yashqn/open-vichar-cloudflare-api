import { connect } from "cloudflare:sockets";
import { sendSmtpsEmail } from "cf-workers-smtps";
import type { WorkerEnv } from "../types.js";

/**
 * Native Cloudflare Workers transactional email client.
 * Delegates implicit-TLS SMTPS (port 465) delivery to the published `cf-workers-smtps`
 * npm package (powered by `cloudflare:sockets`), with optional Brevo/Resend HTTP fallbacks.
 */

export type MailerMode = "brevo" | "resend" | "smtp" | "log";

/** Resolves the active transactional email transport from Worker bindings/secrets. */
export function getActiveMailerMode(env: WorkerEnv): MailerMode {
  const from = resolveEmailFrom(env);
  if (env.BREVO_API_KEY?.trim() && from) {
    return "brevo";
  }
  if (env.RESEND_API_KEY?.trim() && from) {
    return "resend";
  }
  if (env.SMTP_HOST?.trim() && env.SMTP_USER?.trim() && env.SMTP_PASS?.trim() && from) {
    return "smtp";
  }
  return "log";
}

function resolveEmailFrom(env: WorkerEnv): string | undefined {
  if (env.EMAIL_FROM?.trim()) {
    return env.EMAIL_FROM.trim();
  }
  if (env.SMTP_USER?.trim()) {
    return `Open Vichar <${env.SMTP_USER.trim()}>`;
  }
  return undefined;
}

function parseEmailFrom(emailFrom: string): { name: string; email: string } {
  const match = /^(.*)<([^<>]+)>$/.exec(emailFrom.trim());
  if (match !== null) {
    const name = (match[1] ?? "").replace(/^["']|["']$/g, "").trim() || "Open Vichar";
    const email = (match[2] ?? "").trim();
    return { name, email };
  }
  return { name: "Open Vichar", email: emailFrom.trim() };
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/** Builds a clean, XSS-escaped HTML email template for 6-digit verification/reset codes. */
export function buildVerificationCodeEmailHtml(params: {
  heading: string;
  intro: string;
  code: string;
  footer: string;
}): string {
  return [
    '<div style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:480px;margin:0 auto;padding:28px 20px;color:#0f1419;background:#ffffff;">',
    '<div style="font-size:20px;font-weight:800;letter-spacing:-0.02em;margin-bottom:6px;">Open Vichar · विचार</div>',
    `<h2 style="font-size:18px;margin:16px 0 8px;">${escapeHtml(params.heading)}</h2>`,
    `<p style="font-size:15px;line-height:1.5;color:#333;margin:0 0 20px;">${escapeHtml(params.intro)}</p>`,
    `<div style="font-size:32px;font-weight:800;letter-spacing:0.22em;padding:16px 20px;border:1px solid #d0d7de;border-radius:12px;background:#f6f8fa;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${escapeHtml(params.code)}</div>`,
    `<p style="font-size:13px;line-height:1.5;color:#57606a;margin:18px 0 0;">${escapeHtml(params.footer)}</p>`,
    "</div>",
  ].join("");
}

/**
 * Dispatches a transactional email using the active transport (`brevo` -> `resend` -> `smtp`).
 * On Cloudflare Workers Free tier, direct Gmail SMTPS (`smtp.gmail.com:465`) runs via `cf-workers-smtps`.
 */
export async function sendTransactionalEmail(
  env: WorkerEnv,
  params: {
    to: string;
    subject: string;
    text: string;
    html?: string;
  },
): Promise<{ delivered: boolean; mode: MailerMode }> {
  const mode = getActiveMailerMode(env);
  const from = resolveEmailFrom(env);

  if (mode === "brevo" && env.BREVO_API_KEY && from) {
    const sender = parseEmailFrom(from);
    const res = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "api-key": env.BREVO_API_KEY.trim(),
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        sender,
        to: [{ email: params.to }],
        subject: params.subject,
        textContent: params.text,
        ...(params.html !== undefined ? { htmlContent: params.html } : {}),
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`Brevo delivery failed (${String(res.status)})`);
    }
    return { delivered: true, mode: "brevo" };
  }

  if (mode === "resend" && env.RESEND_API_KEY && from) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY.trim()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [params.to],
        subject: params.subject,
        text: params.text,
        ...(params.html !== undefined ? { html: params.html } : {}),
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`Resend delivery failed (${String(res.status)})`);
    }
    return { delivered: true, mode: "resend" };
  }

  if (mode === "smtp" && env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASS && from) {
    const port = Number.parseInt(env.SMTP_PORT ?? "465", 10) || 465;
    await sendSmtpsEmail({
      host: env.SMTP_HOST.trim(),
      port,
      auth: {
        user: env.SMTP_USER.trim(),
        pass: env.SMTP_PASS,
      },
      ehloDomain: "open-vichar.pages.dev",
      connect,
      message: {
        from,
        to: params.to,
        subject: params.subject,
        text: params.text,
        ...(params.html !== undefined ? { html: params.html } : {}),
      },
    });
    return { delivered: true, mode: "smtp" };
  }

  console.log(
    JSON.stringify({ msg: "Email logged (no transport configured)", to: params.to, subject: params.subject }),
  );
  return { delivered: false, mode: "log" };
}
