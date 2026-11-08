import nodemailer from 'nodemailer';

/** A file the HTML refers to by `cid:<cid>`, so it shows inline without a remote fetch. */
export interface MailAttachment {
  cid: string;
  filename: string;
  contentType: string;
  content: Buffer;
}

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
  html?: string;
  attachments?: MailAttachment[];
}

/** What the app sends. Providers implement the same method; callers never see the provider. */
export interface Mailer {
  send(message: MailMessage): Promise<void>;
}

/** The subset of a nodemailer transport this module uses. Injected in tests. */
export interface MailTransport {
  sendMail(options: {
    from: string;
    to: string;
    subject: string;
    text: string;
    html?: string;
    attachments?: MailAttachment[];
  }): Promise<unknown>;
}

export interface SmtpMailerOptions {
  host: string;
  port: number;
  secure: boolean;
  from: string;
  transport?: MailTransport;
}

export interface MailEnv {
  MAIL_SMTP_HOST: string;
  MAIL_SMTP_PORT: number;
  MAIL_SMTP_SECURE: boolean;
  MAIL_FROM: string;
}

/**
 * Mailer over plain SMTP. In development it points at Mailpit, which catches every
 * message without delivering it. A production provider (for example Postmark) will
 * implement the same Mailer interface and be selected in createMailerFromEnv.
 */
export function createSmtpMailer(options: SmtpMailerOptions): Mailer {
  const transport =
    options.transport ??
    nodemailer.createTransport({
      host: options.host,
      port: options.port,
      secure: options.secure,
    });

  return {
    async send(message) {
      await transport.sendMail({ from: options.from, ...message });
    },
  };
}

export function createMailerFromEnv(env: MailEnv): Mailer {
  return createSmtpMailer({
    host: env.MAIL_SMTP_HOST,
    port: env.MAIL_SMTP_PORT,
    secure: env.MAIL_SMTP_SECURE,
    from: env.MAIL_FROM,
  });
}
