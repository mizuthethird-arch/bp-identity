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
    subject: 'Te han invitado al equipo de Bar Praza',
    heading: 'Bienvenido al equipo',
    intro: 'Pulsa el botón para elegir tu contraseña y tu PIN de cuatro dígitos.',
    button: 'Crear mi acceso',
    expiry: 'Caduca en 48 horas y solo se puede usar una vez.',
    footer: 'Uso interno. Si no esperabas esta invitación, ignora este correo.',
  },
  gl: {
    subject: 'Convidáronte ao equipo de Bar Praza',
    heading: 'Benvido ao equipo',
    intro: 'Preme o botón para escoller o teu contrasinal e o teu PIN de catro díxitos.',
    button: 'Crear o meu acceso',
    expiry: 'Caduca en 48 horas e só se pode usar unha vez.',
    footer: 'Uso interno. Se non esperabas este convite, ignora este correo.',
  },
};

/** The invitation link sits in the URL fragment, so it never reaches a server log. */
export function renderStaffInvitation(locale: MailLocale, link: string): RenderedMail {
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
