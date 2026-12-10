const nodemailer = require('nodemailer');

function getTransporter() {
  if (process.env.EMAIL_DISABLED === 'true') {
    return null;
  }

  const host = process.env.SMTP_HOST || 'smtp.gmail.com';
  const port = Number(process.env.SMTP_PORT) || 587;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (!user || !pass) {
    return null;
  }

  return nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    auth: { user, pass },
    // Fail fast instead of hanging the request (nodemailer defaults are minutes long).
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 20000,
  });
}

async function sendEmail({ to, subject, text, html, attachments }) {
  if (process.env.EMAIL_DISABLED === 'true') {
    console.log(`[Email Service Sink] Email disabled via EMAIL_DISABLED=true. Suppressed outbound email for: ${to} (Subject: "${subject}")`);
    return { success: true, mode: 'disabled_sink', messageId: `mock-sink-${Date.now()}` };
  }

  // Google Apps Script web app: sends from the organisation's own Gmail over HTTPS.
  if (process.env.EMAIL_WEBHOOK_URL) {
    if (!process.env.EMAIL_WEBHOOK_SECRET) return { success: false, error: 'Set EMAIL_WEBHOOK_SECRET (same value as in the Apps Script).' };
    try {
      const res = await fetch(process.env.EMAIL_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify({
          secret: process.env.EMAIL_WEBHOOK_SECRET,
          to,
          subject,
          html: html || '',
          text: text || '',
          fromName: process.env.EMAIL_FROM_NAME || "Ta'meer-e-Rekhta",
          attachments: Array.isArray(attachments)
            ? attachments.filter((x) => x.content).map((x) => ({
                name: x.filename,
                mimeType: x.contentType || 'application/octet-stream',
                data: Buffer.from(x.content).toString('base64'),
              }))
            : [],
        }),
        redirect: 'follow',
        signal: AbortSignal.timeout(25000),
      });
      const raw = await res.text();
      let data = {};
      try { data = JSON.parse(raw); } catch {}
      if (!res.ok || !data.ok) {
        return { success: false, error: `Email script rejected the message: ${data.error || (raw.includes('<html') ? 'the script URL is wrong or not deployed for "Anyone"' : res.status)}` };
      }
      console.log(`[Email Service] Dispatched email via Apps Script to ${to}`);
      return { success: true, messageId: `apps-script-${Date.now()}` };
    } catch (error) {
      return { success: false, error: `Email script unreachable: ${error.message}` };
    }
  }

  // HTTPS email API (Brevo). Use this where the host blocks SMTP ports (e.g. Render).
  if (process.env.BREVO_API_KEY) {
    const senderEmail = process.env.EMAIL_FROM_ADDRESS || process.env.SMTP_USER;
    if (!senderEmail) return { success: false, error: 'Set EMAIL_FROM_ADDRESS to a sender verified in Brevo.' };
    try {
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'api-key': process.env.BREVO_API_KEY, 'Content-Type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          sender: { name: process.env.EMAIL_FROM_NAME || "Ta'meer-e-Rekhta", email: senderEmail },
          to: String(to).split(',').map((e) => ({ email: e.trim() })).filter((x) => x.email),
          subject,
          htmlContent: html || undefined,
          textContent: text || undefined,
          attachment: Array.isArray(attachments) && attachments.length
            ? attachments.filter((x) => x.content).map((x) => ({ name: x.filename, content: Buffer.from(x.content).toString('base64') }))
            : undefined,
        }),
        signal: AbortSignal.timeout(15000),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { success: false, error: `Email API rejected the message: ${data.message || res.status}` };
      console.log(`[Email Service] Dispatched email via Brevo to ${to} (MessageId: ${data.messageId})`);
      return { success: true, messageId: data.messageId };
    } catch (error) {
      return { success: false, error: `Email API unreachable: ${error.message}` };
    }
  }

  const transporter = getTransporter();
  const from = process.env.SMTP_FROM || `"Ta'meer-e-Rekhta" <${process.env.SMTP_USER || 'no-reply@rekhta.org'}>`;

  if (!transporter) {
    console.warn(`[Email Service Notice] SMTP not fully configured. Email skipped for: ${to} (Subject: "${subject}")`);
    return { success: false, mode: 'mock' };
  }

  try {
    const info = await transporter.sendMail({
      from,
      to,
      subject,
      text,
      html,
      attachments,
    });
    console.log(`[Email Service] Dispatched email to ${to} (MessageId: ${info.messageId})`);
    return { success: true, messageId: info.messageId };
  } catch (error) {
    console.error(`[Email Service Error] Failed to send email to ${to}:`, error.message);
    const timedOut = /timeout|ETIMEDOUT|ECONNREFUSED|ENETUNREACH|ECONNRESET/i.test(`${error.code || ''} ${error.message}`);
    return {
      success: false,
      error: timedOut
        ? `Could not reach the mail server (${error.code || error.message}). The hosting server may be blocking SMTP.`
        : error.message,
    };
  }
}

module.exports = { sendEmail, getTransporter };
