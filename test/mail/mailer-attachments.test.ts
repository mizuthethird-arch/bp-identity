import { describe, expect, it, vi } from 'vitest';
import { createSmtpMailer, type MailTransport } from '../../src/mail/mailer.js';

describe('createSmtpMailer with inline attachments', () => {
  it('passes each attachment through with its content id, type and bytes', async () => {
    const sendMail = vi.fn().mockResolvedValue({});
    const transport: MailTransport = { sendMail };
    const mailer = createSmtpMailer({
      host: 'localhost',
      port: 1025,
      secure: false,
      from: 'no-reply@praza.local',
      transport,
    });
    const logo = Buffer.from([0x89, 0x50, 0x4e, 0x47]);

    await mailer.send({
      to: 'encargado@example.com',
      subject: 'Tu código',
      text: 'Hola',
      html: '<img src="cid:praza-logo">',
      attachments: [
        { cid: 'praza-logo', filename: 'praza-logo.png', contentType: 'image/png', content: logo },
      ],
    });

    expect(sendMail).toHaveBeenCalledWith(
      expect.objectContaining({
        attachments: [
          {
            cid: 'praza-logo',
            filename: 'praza-logo.png',
            contentType: 'image/png',
            content: logo,
          },
        ],
      }),
    );
  });

  it('sends no attachments field when the message has none', async () => {
    const sendMail = vi.fn().mockResolvedValue({});
    const mailer = createSmtpMailer({
      host: 'localhost',
      port: 1025,
      secure: false,
      from: 'no-reply@praza.local',
      transport: { sendMail },
    });

    await mailer.send({ to: 'a@example.com', subject: 'S', text: 'T' });

    expect(sendMail.mock.calls[0]?.[0]).not.toHaveProperty('attachments');
  });
});
