import {
  logoAttachment,
  paragraph,
  renderFrame,
  type MailLocale,
  type RenderedMail,
} from './layout.js';

interface Copy {
  subject: string;
  heading: string;
  body: string;
  footer: string;
}

const COPY: Record<MailLocale, Copy> = {
  es: {
    subject: 'Tu contraseña de Bar Praza se ha cambiado',
    heading: 'Tu contraseña se ha cambiado',
    body: 'Tu contraseña del panel se ha cambiado. Si no fuiste tú, avisa al encargado.',
    footer: 'Uso interno. Si no tienes acceso, pide ayuda a tu responsable.',
  },
  gl: {
    subject: 'O teu contrasinal de Bar Praza cambiou',
    heading: 'O teu contrasinal cambiou',
    body: 'O teu contrasinal do panel cambiou. Se non fuches ti, avisa ao encargado.',
    footer: 'Uso interno. Se non tes acceso, pide axuda ao teu responsable.',
  },
};

/** A notice after a reset. It carries no link and no secret. */
export function renderStaffPasswordChanged(locale: MailLocale): RenderedMail {
  const copy = COPY[locale];
  return {
    subject: copy.subject,
    text: [copy.body, '', copy.footer].join('\n'),
    html: renderFrame({
      heading: copy.heading,
      bodyHtml: paragraph(copy.body, '0 0 0'),
      footer: copy.footer,
    }),
    attachments: [logoAttachment()],
  };
}
