export type MailLocale = 'es' | 'gl';

export interface RenderedMail {
  subject: string;
  text: string;
  html: string;
}

interface Copy {
  subject: string;
  codeLabel: string;
  intro: string;
  expiry: string;
  ignore: string;
  button: string;
}

const COPY: Record<MailLocale, Copy> = {
  es: {
    subject: 'Tu enlace para entrar en Bar Praza',
    codeLabel: 'Tu código:',
    intro: 'O entra con este enlace:',
    expiry: 'Caduca en 15 minutos y solo funciona una vez.',
    ignore: 'Si no lo pediste, puedes ignorar este correo.',
    button: 'Entrar en Bar Praza',
  },
  gl: {
    subject: 'A túa ligazón para entrar en Bar Praza',
    codeLabel: 'O teu código:',
    intro: 'Ou entra coa seguinte ligazón:',
    expiry: 'Caduca en 15 minutos e só funciona unha vez.',
    ignore: 'Se non o pediches, podes ignorar este correo.',
    button: 'Entrar en Bar Praza',
  },
};

/** Galician only when the first Accept-Language entry is Galician. Spanish otherwise. */
export function pickLocale(acceptLanguage: string | undefined): MailLocale {
  const first = acceptLanguage?.split(',')[0]?.trim().toLowerCase() ?? '';
  return first === 'gl' || first.startsWith('gl-') ? 'gl' : 'es';
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * The six-digit code is shown in large type with the link as a fallback. The link
 * sits in the URL fragment, so it never reaches a server log.
 */
export function renderStaffMagicLink(locale: MailLocale, link: string, code: string): RenderedMail {
  const copy = COPY[locale];
  const shown = `${code.slice(0, 3)} ${code.slice(3)}`;
  const safeLink = escapeHtml(link);
  return {
    subject: copy.subject,
    text: [`${copy.codeLabel} ${shown}`, '', copy.intro, link, '', copy.expiry, copy.ignore].join(
      '\n',
    ),
    html: [
      `<p>${copy.codeLabel}</p>`,
      `<p style="font-size:32px;font-weight:700;letter-spacing:6px">${shown}</p>`,
      `<p>${copy.intro}</p>`,
      `<p><a href="${safeLink}">${copy.button}</a></p>`,
      `<p>${copy.expiry}</p>`,
      `<p>${copy.ignore}</p>`,
    ].join('\n'),
  };
}
