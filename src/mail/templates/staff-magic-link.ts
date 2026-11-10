import {
  FONT,
  INK,
  MUTED,
  PAPER,
  logoAttachment,
  paragraph,
  renderFrame,
  type MailLocale,
  type RenderedMail,
} from './layout.js';

export { pickLocale, type MailLocale } from './layout.js';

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
  const bodyHtml = [
    paragraph(copy.intro, '0 0 28px'),
    `<table role="presentation" align="center" cellpadding="0" cellspacing="0"><tr>${codeCells(code)}</tr></table>`,
    `<p style="margin:28px 0 0;font-family:${FONT};font-size:15px;color:${MUTED}">${copy.ignore}</p>`,
  ].join('\n');
  return {
    subject: copy.subject,
    text: [`${copy.codeLabel} ${shown}`, '', copy.intro, '', copy.ignore, '', copy.footer].join(
      '\n',
    ),
    html: renderFrame({ heading: copy.heading, bodyHtml, footer: copy.footer }),
    attachments: [logoAttachment()],
  };
}
