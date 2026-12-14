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
    subject: 'Confirma tu nuevo correo de Bar Praza',
    heading: 'Confirma tu nuevo correo',
    intro: 'Pulsa el botón para usar esta dirección en tu cuenta.',
    button: 'Confirmar correo',
    expiry: 'Caduca en 24 horas. Si no lo pediste, ignora este correo.',
    footer: 'Recibes este correo porque alguien pidió usar esta dirección en Bar Praza.',
  },
  gl: {
    subject: 'Confirma o teu novo correo de Bar Praza',
    heading: 'Confirma o teu novo correo',
    intro: 'Preme o botón para usar este enderezo na túa conta.',
    button: 'Confirmar correo',
    expiry: 'Caduca en 24 horas. Se non o pediches, ignora este correo.',
    footer: 'Recibes este correo porque alguén pediu usar este enderezo en Bar Praza.',
  },
};

/** The confirmation link sits in the URL fragment, so it never reaches a server log. */
export function renderCustomerEmailChange(locale: MailLocale, link: string): RenderedMail {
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
