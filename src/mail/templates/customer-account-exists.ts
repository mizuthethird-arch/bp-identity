import {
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
  footer: string;
}

const COPY: Record<MailLocale, Copy> = {
  es: {
    subject: 'Ya tienes una cuenta en Bar Praza',
    heading: 'Ya tienes una cuenta',
    intro:
      'Alguien ha intentado crear una cuenta con este correo, pero ya existe. Entra con tu contraseña o pide un enlace para restablecerla.',
    button: 'Entrar',
    footer: 'Si no fuiste tú, ignora este correo.',
  },
  gl: {
    subject: 'Xa tes unha conta en Bar Praza',
    heading: 'Xa tes unha conta',
    intro:
      'Alguén intentou crear unha conta con este correo, pero xa existe. Entra co teu contrasinal ou pide un enlace para restablecelo.',
    button: 'Entrar',
    footer: 'Se non foi ti, ignora este correo.',
  },
};

/** Sent instead of a new account when the address is already registered. It names no personal data. */
export function renderCustomerAccountExists(locale: MailLocale, loginLink: string): RenderedMail {
  const copy = COPY[locale];
  return {
    subject: copy.subject,
    text: [copy.intro, '', loginLink, '', copy.footer].join('\n'),
    html: renderFrame({
      heading: copy.heading,
      bodyHtml: [paragraph(copy.intro, '0 0 24px'), button(loginLink, copy.button)].join('\n'),
      footer: copy.footer,
    }),
    attachments: [logoAttachment()],
  };
}
