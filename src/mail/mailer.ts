const TIMEOUT_MS = 10_000;

export type MailLocale = 'es' | 'gl';

/** One of the account mails. bp-notify holds the texts. */
export interface MailMessage {
  template:
    | 'staff_magic_link'
    | 'staff_invitation'
    | 'staff_password_reset'
    | 'staff_password_changed'
    | 'customer_password_reset'
    | 'customer_email_change'
    | 'customer_account_exists';
  to: string;
  locale: MailLocale;
  /** The link or the code of the mail. Never logged. */
  variables: Record<string, string>;
}

export interface Mailer {
  send(message: MailMessage): Promise<void>;
}

export interface NotifyMailerOptions {
  notifyUrl: string;
  /** A service token with the notifications.send scope, or null when identity has no client for it. */
  mintToken: () => Promise<string | null>;
}

/** Sends the account mails through bp-notify. Fails when the mail did not go out. */
export function createNotifyMailer({ notifyUrl, mintToken }: NotifyMailerOptions): Mailer {
  return {
    async send(message) {
      const response = await fetch(`${notifyUrl.replace(/\/$/, '')}/internal/notifications`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${(await mintToken()) ?? ''}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ channel: 'email', ...message }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!response.ok) throw new Error(`The mail was not sent: ${String(response.status)}`);
    },
  };
}

/** Galician only when the first Accept-Language entry is Galician. Spanish otherwise. */
export function pickLocale(acceptLanguage: string | undefined): MailLocale {
  const first = acceptLanguage?.split(',')[0]?.trim().toLowerCase() ?? '';
  return first === 'gl' || first.startsWith('gl-') ? 'gl' : 'es';
}
