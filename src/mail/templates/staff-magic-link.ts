import type { MailAttachment } from '../mailer.js';
import { PRAZA_LOGO_PNG_BASE64 } from '../assets/praza-logo.js';

export type MailLocale = 'es' | 'gl';

export interface RenderedMail {
  subject: string;
  text: string;
  html: string;
  attachments: MailAttachment[];
}

const LOGO_CID = 'praza-logo';

interface Copy {
  subject: string;
  codeLabel: string;
  heading: string;
  intro: string;
  ignore: string;
  footer: string;
}

const COPY: Record<MailLocale, Copy> = {
  es: {
    subject: 'Tu código para entrar a Bar Praza',
    codeLabel: 'Tu código:',
    heading: 'Tu código de acceso',
    intro: 'Introduce este código en la pantalla de acceso. Caduca en 15 minutos.',
    ignore: 'Si no has pedido este código, ignora este correo.',
    footer: 'Uso interno. Si no tienes acceso, pide ayuda a tu responsable.',
  },
  gl: {
    subject: 'O teu código para entrar en Bar Praza',
    codeLabel: 'O teu código:',
    heading: 'O teu código de acceso',
    intro: 'Introduce este código na pantalla de acceso. Caduca en 15 minutos.',
    ignore: 'Se non pediches este código, ignora este correo.',
    footer: 'Uso interno. Se non tes acceso, pide axuda ao teu responsable.',
  },
};

/** Galician only when the first Accept-Language entry is Galician. Spanish otherwise. */
export function pickLocale(acceptLanguage: string | undefined): MailLocale {
  const first = acceptLanguage?.split(',')[0]?.trim().toLowerCase() ?? '';
  return first === 'gl' || first.startsWith('gl-') ? 'gl' : 'es';
}

// Colours from the Bar Praza mail design. Inline styles only, and no remote images,
// so the mail renders the same in clients that strip <style> blocks.
const INK = '#1e1b18';
const PAPER = '#e9e1d3';
const MUTED = '#5a5044';
const OUTER = '#ddd3c3';
const ORANGE = '#e8892b';

function codeCells(code: string): string {
  return code
    .split('')
    .map(
      (digit) =>
        `<td class="code-digit" style="width:52px;height:64px;border:2px solid ${INK};` +
        `background:${PAPER};font-family:'Courier New',Courier,monospace;font-size:32px;` +
        `font-weight:700;color:${INK};text-align:center">${digit}</td>`,
    )
    .join('<td style="width:8px"></td>');
}

/**
 * The mail carries the six-digit code and nothing else. There is no link, so the
 * sign-in secret exists only in the email as the code.
 */
export function renderStaffMagicLink(locale: MailLocale, code: string): RenderedMail {
  const copy = COPY[locale];
  const shown = `${code.slice(0, 3)} ${code.slice(3)}`;
  const font = 'Arial,Helvetica,sans-serif';
  return {
    subject: copy.subject,
    text: [`${copy.codeLabel} ${shown}`, '', copy.intro, '', copy.ignore, '', copy.footer].join(
      '\n',
    ),
    html: [
      `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${OUTER};padding:32px 0">`,
      '<tr><td align="center">',
      `<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:100%;border:2px solid ${INK};font-family:${font}">`,
      `<tr><td style="background:${INK};padding:16px 28px">`,
      '<table role="presentation" cellpadding="0" cellspacing="0"><tr>',
      `<td style="padding-right:14px"><img src="cid:${LOGO_CID}" width="64" height="64" alt="Bar Praza" style="display:block;width:64px;height:64px;border:0"></td>`,
      `<td><span style="font-family:'Arial Black',Arial,sans-serif;font-size:30px;font-weight:900;letter-spacing:1px;color:${ORANGE}">BAR PRAZA</span></td>`,
      '</tr></table>',
      '</td></tr>',
      `<tr><td style="background:${PAPER};padding:32px 28px">`,
      `<h1 style="margin:0 0 12px;font-family:${font};font-size:30px;line-height:1.2;color:${INK}">${copy.heading}</h1>`,
      `<p style="margin:0 0 28px;font-size:16px;line-height:1.5;color:${MUTED}">${copy.intro}</p>`,
      `<table role="presentation" align="center" cellpadding="0" cellspacing="0"><tr>${codeCells(code)}</tr></table>`,
      `<p style="margin:28px 0 0;font-size:15px;color:${MUTED}">${copy.ignore}</p>`,
      '</td></tr>',
      `<tr><td style="background:${PAPER};padding:16px 28px;border-top:2px solid ${INK};font-size:13px;color:${MUTED}">${copy.footer}</td></tr>`,
      '</table>',
      '</td></tr>',
      '</table>',
    ].join('\n'),
    attachments: [
      {
        cid: LOGO_CID,
        filename: 'praza-logo.png',
        contentType: 'image/png',
        content: Buffer.from(PRAZA_LOGO_PNG_BASE64, 'base64'),
      },
    ],
  };
}
