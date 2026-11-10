import { PRAZA_LOGO_PNG_BASE64 } from '../assets/praza-logo.js';
import type { MailAttachment } from '../mailer.js';

export type MailLocale = 'es' | 'gl';

export interface RenderedMail {
  subject: string;
  text: string;
  html: string;
  attachments: MailAttachment[];
}

export const LOGO_CID = 'praza-logo';

// Colours from the Bar Praza mail design. Inline styles only, and no remote images,
// so the mail renders the same in clients that strip <style> blocks.
export const INK = '#1e1b18';
export const PAPER = '#e9e1d3';
export const MUTED = '#5a5044';
const OUTER = '#ddd3c3';
const ORANGE = '#e8892b';
export const FONT = 'Arial,Helvetica,sans-serif';

/** Galician only when the first Accept-Language entry is Galician. Spanish otherwise. */
export function pickLocale(acceptLanguage: string | undefined): MailLocale {
  const first = acceptLanguage?.split(',')[0]?.trim().toLowerCase() ?? '';
  return first === 'gl' || first.startsWith('gl-') ? 'gl' : 'es';
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** The mascot, attached inline and shown through `cid:praza-logo`. */
export function logoAttachment(): MailAttachment {
  return {
    cid: LOGO_CID,
    filename: 'praza-logo.png',
    contentType: 'image/png',
    content: Buffer.from(PRAZA_LOGO_PNG_BASE64, 'base64'),
  };
}

/** The Bar Praza frame: dark header with the logo, heading, body, and an internal footer. */
export function renderFrame(parts: { heading: string; bodyHtml: string; footer: string }): string {
  return [
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${OUTER};padding:32px 0">`,
    '<tr><td align="center">',
    `<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:100%;border:2px solid ${INK};font-family:${FONT}">`,
    `<tr><td style="background:${INK};padding:16px 28px">`,
    '<table role="presentation" cellpadding="0" cellspacing="0"><tr>',
    `<td style="padding-right:14px"><img src="cid:${LOGO_CID}" width="64" height="64" alt="Bar Praza" style="display:block;width:64px;height:64px;border:0"></td>`,
    `<td><span style="font-family:'Arial Black',Arial,sans-serif;font-size:30px;font-weight:900;letter-spacing:1px;color:${ORANGE}">BAR PRAZA</span></td>`,
    '</tr></table>',
    '</td></tr>',
    `<tr><td style="background:${PAPER};padding:32px 28px">`,
    `<h1 style="margin:0 0 12px;font-family:${FONT};font-size:30px;line-height:1.2;color:${INK}">${parts.heading}</h1>`,
    parts.bodyHtml,
    '</td></tr>',
    `<tr><td style="background:${PAPER};padding:16px 28px;border-top:2px solid ${INK};font-size:13px;color:${MUTED}">${parts.footer}</td></tr>`,
    '</table>',
    '</td></tr>',
    '</table>',
  ].join('\n');
}

/** A paragraph in the body colour. */
export function paragraph(text: string, margin = '0 0 28px'): string {
  return `<p style="margin:${margin};font-size:16px;line-height:1.5;color:${MUTED}">${text}</p>`;
}

/** The dark button. The label is trusted copy; the link must be escaped by the caller. */
export function button(href: string, label: string): string {
  return `<p style="margin:0 0 28px"><a href="${escapeHtml(href)}" style="display:inline-block;padding:12px 22px;background:${INK};color:${PAPER};font-size:15px;font-weight:700;text-decoration:none">${label}</a></p>`;
}
