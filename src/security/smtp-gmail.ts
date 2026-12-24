import { connect } from "cloudflare:sockets";
import type { WorkerEnv } from "../types.js";

/**
 * Native Cloudflare Workers transactional email client.
 * Uses `cloudflare:sockets` (`secureTransport: "on"`) to connect directly to Gmail's
 * SMTPS server on port 465 — works on the Cloudflare Workers Free plan with zero
 * third-party email vendors (no Brevo/Resend required) using your existing Gmail App Password!
 */

export type MailerMode = "brevo" | "resend" | "smtp" | "log";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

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

/** Base64-encodes a UTF-8 string safely for SMTP `AUTH LOGIN` and MIME headers. */
function toBase64Utf8(text: string): string {
  const bytes = encoder.encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

/**
 * Minimal RFC 5321 SMTPS (TLS on port 465) sender built directly on `cloudflare:sockets`.
 * Handles multi-line SMTP server replies, `AUTH LOGIN`, and dot-stuffed `multipart/alternative`
 * MIME bodies (plain text + HTML).
 */
async function sendViaSmtps(params: {
  host: string;
  port: number;
  user: string;
  pass: string;
  from: string;
  to: string;
  subject: string;
  text: string;
  html?: string;
}): Promise<void> {
  const socket = connect(
    { hostname: params.host, port: params.port },
    { secureTransport: "on", allowHalfOpen: false },
  );
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();

  let buffer = "";

  /** Reads a complete single- or multi-line SMTP response (`XYZ ...` terminates the reply). */
  const readResponse = async (): Promise<{ code: number; text: string }> => {
    const lines: string[] = [];
    while (true) {
      let idx = buffer.indexOf("\n");
      while (idx === -1) {
        const chunk = await reader.read();
        if (chunk.done) {
          throw new Error("SMTP connection closed unexpectedly.");
        }
        buffer += decoder.decode(chunk.value, { stream: true });
        idx = buffer.indexOf("\n");
      }
      const line = buffer.slice(0, idx).replace(/\r$/, "");
      buffer = buffer.slice(idx + 1);
      lines.push(line);
      // RFC 5321: final line of a multi-line reply has a space after the 3-digit status code.
      if (/^\d{3} /.test(line)) {
        return { code: Number.parseInt(line.slice(0, 3), 10), text: lines.join("\n") };
      }
    }
  };

  const sendCommand = async (cmd: string, expectedCodes: readonly number[]): Promise<void> => {
    await writer.write(encoder.encode(`${cmd}\r\n`));
    const res = await readResponse();
    if (!expectedCodes.includes(res.code)) {
      throw new Error(`SMTP command rejected (${String(res.code)}): ${res.text.slice(0, 200)}`);
    }
  };

  try {
    // 1. Server greeting (220)
    const greeting = await readResponse();
    if (greeting.code !== 220) {
      throw new Error(`SMTP greeting failed (${String(greeting.code)})`);
    }

    // 2. EHLO + AUTH LOGIN
    await sendCommand("EHLO vichar.vichar-app.workers.dev", [250]);
    await sendCommand("AUTH LOGIN", [334]);
    await sendCommand(toBase64Utf8(params.user), [334]);
    await sendCommand(toBase64Utf8(params.pass.replace(/\s+/g, "")), [235]);

    // 3. Envelope MAIL FROM / RCPT TO / DATA
    const sender = parseEmailFrom(params.from);
    const cleanTo = params.to.replace(/[\r\n<>]/g, "").trim();
    const cleanSubject = params.subject.replace(/[\r\n]+/g, " ").trim();
    await sendCommand(`MAIL FROM:<${sender.email}>`, [250]);
    await sendCommand(`RCPT TO:<${cleanTo}>`, [250, 251]);
    await sendCommand("DATA", [354]);

    // 4. Build RFC 2822 MIME multipart/alternative payload with dot-stuffing.
    const boundary = `vichar_${crypto.randomUUID().replaceAll("-", "")}`;
    const messageId = `<${crypto.randomUUID()}@vichar-app.workers.dev>`;
    const rawHeaders = [
      `From: ${params.from}`,
      `To: <${cleanTo}>`,
      `Subject: =?UTF-8?B?${toBase64Utf8(cleanSubject)}?=`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: ${messageId}`,
      "MIME-Version: 1.0",
    ];

    let mimeBody: string;
    if (params.html !== undefined) {
      rawHeaders.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
      mimeBody = [
        `--${boundary}`,
        'Content-Type: text/plain; charset="UTF-8"',
        "Content-Transfer-Encoding: base64",
        "",
        toBase64Utf8(params.text),
        `--${boundary}`,
        'Content-Type: text/html; charset="UTF-8"',
        "Content-Transfer-Encoding: base64",
        "",
        toBase64Utf8(params.html),
        `--${boundary}--`,
      ].join("\r\n");
    } else {
      rawHeaders.push('Content-Type: text/plain; charset="UTF-8"');
      rawHeaders.push("Content-Transfer-Encoding: base64");
      mimeBody = toBase64Utf8(params.text);
    }

    const fullMessage = `${rawHeaders.join("\r\n")}\r\n\r\n${mimeBody}`;
    // RFC 5321 dot-stuffing: any line starting with "." gets an extra leading ".".
    const stuffed = fullMessage.replace(/(^|\r\n)\./g, "$1..");
    await writer.write(encoder.encode(`${stuffed}\r\n.\r\n`));
    const dataRes = await readResponse();
    if (dataRes.code !== 250) {
      throw new Error(`SMTP DATA rejected (${String(dataRes.code)}): ${dataRes.text.slice(0, 200)}`);
    }

    await writer.write(encoder.encode("QUIT\r\n")).catch(() => undefined);
  } finally {
    reader.releaseLock();
    writer.releaseLock();
    await socket.close().catch(() => undefined);
  }
}

/**
 * Dispatches a transactional email using the active transport (`brevo` -> `resend` -> `smtp`).
 * On Cloudflare Workers Free tier, direct Gmail SMTPS (`smtp.gmail.com:465`) works natively!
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
    await sendViaSmtps({
      host: env.SMTP_HOST.trim(),
      port,
      user: env.SMTP_USER.trim(),
      pass: env.SMTP_PASS,
      from,
      to: params.to,
      subject: params.subject,
      text: params.text,
      html: params.html,
    });
    return { delivered: true, mode: "smtp" };
  }

  console.log(JSON.stringify({ msg: "Email logged (no transport configured)", to: params.to, subject: params.subject }));
  return { delivered: false, mode: "log" };
}
