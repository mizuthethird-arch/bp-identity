import { describe, expect, it, vi } from 'vitest';
import {
  createMailerFromEnv,
  createSmtpMailer,
  type MailTransport,
} from '../../src/mail/mailer.js';

const FROM = 'no-reply@praza.local';

function fakeTransport(sendMail: MailTransport['sendMail']): MailTransport {
  return { sendMail };
}

describe('createSmtpMailer', () => {
  it('sends from the configured sender with the message fields', async () => {
    const sendMail = vi.fn().mockResolvedValue({});
    const mailer = createSmtpMailer({
      host: 'localhost',
      port: 1025,
      secure: false,
      from: FROM,
      transport: fakeTransport(sendMail),
    });

    await mailer.send({
      to: 'encargado@example.com',
      subject: 'Bienvenido',
      text: 'Hola',
      html: '<p>Hola</p>',
    });

    expect(sendMail).toHaveBeenCalledWith({
      from: FROM,
      to: 'encargado@example.com',
      subject: 'Bienvenido',
      text: 'Hola',
      html: '<p>Hola</p>',
    });
  });

  it('sends a plain-text message without an html part', async () => {
    const sendMail = vi.fn().mockResolvedValue({});
    const mailer = createSmtpMailer({
      host: 'localhost',
      port: 1025,
      secure: false,
      from: FROM,
      transport: fakeTransport(sendMail),
    });

    await mailer.send({ to: 'encargado@example.com', subject: 'Hola', text: 'Hola' });

    expect(sendMail.mock.calls[0]?.[0]).not.toHaveProperty('html');
  });

  it('lets transport errors reach the caller', async () => {
    const mailer = createSmtpMailer({
      host: 'localhost',
      port: 1025,
      secure: false,
      from: FROM,
      transport: fakeTransport(vi.fn().mockRejectedValue(new Error('connection refused'))),
    });

    await expect(
      mailer.send({ to: 'encargado@example.com', subject: 'Hola', text: 'Hola' }),
    ).rejects.toThrow('connection refused');
  });

  it('builds a real SMTP transport when none is injected', () => {
    const mailer = createSmtpMailer({ host: 'localhost', port: 1025, secure: false, from: FROM });
    expect(typeof mailer.send).toBe('function');
  });
});

describe('createMailerFromEnv', () => {
  it('builds a mailer from the MAIL_* settings', () => {
    const mailer = createMailerFromEnv({
      MAIL_SMTP_HOST: 'mailpit',
      MAIL_SMTP_PORT: 1025,
      MAIL_SMTP_SECURE: false,
      MAIL_FROM: FROM,
    });
    expect(typeof mailer.send).toBe('function');
  });
});
