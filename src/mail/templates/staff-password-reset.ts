import {
  FONT,
  MUTED,
  button,
  logoAttachment,
  paragraph,
  renderFrame,
  type MailLocale,
  type RenderedMail,
} from './layout.js';

interface Copy {
  subject: string;
  heading: string;
  intro: string;
  button: string;
  expiry: string;
  footer: string;
}

const COPY: Record<MailLocale, Copy> = {
  es: {
    subject: 'Restablece tu contraseña de Bar Praza',
    heading: 'Restablece tu contraseña',
    intro: 'Pulsa el botón para crear una contraseña nueva.',
    button: 'Crear contraseña nueva',
    expiry: 'Caduca en 30 minutos. Si no lo pediste, ignora este correo.',
    footer: 'Uso interno. Si no tienes acceso, pide ayuda a tu responsable.',
  },
  gl: {
    subject: 'Restablece o teu contrasinal de Bar Praza',
    heading: 'Restablece o teu contrasinal',
    intro: 'Preme o botón para crear un contrasinal novo.',
    button: 'Crear contrasinal novo',
    expiry: 'Caduca en 30 minutos. Se non o pediches, ignora este correo.',
    footer: 'Uso interno. Se non tes acceso, pide axuda ao teu responsable.',
  },
};

/** The reset link sits in the URL fragment, so it never reaches a server log. */
export function renderStaffPasswordReset(locale: MailLocale, link: string): RenderedMail {
  const copy = COPY[locale];
  const bodyHtml = [
    paragraph(copy.intro, '0 0 24px'),
    button(link, copy.button),
    `<p style="margin:0;font-family:${FONT};font-size:15px;color:${MUTED}">${copy.expiry}</p>`,
  ].join('\n');
  return {
    subject: copy.subject,
    text: [copy.intro, '', link, '', copy.expiry, '', copy.footer].join('\n'),
    html: renderFrame({ heading: copy.heading, bodyHtml, footer: copy.footer }),
    attachments: [logoAttachment()],
  };
}
