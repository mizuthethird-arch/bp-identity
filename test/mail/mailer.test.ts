import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import {
  createNotifyMailer,
  pickLocale,
  type Mailer,
  type MailMessage,
} from '../../src/mail/mailer.js';

const message: MailMessage = {
  template: 'staff_password_reset',
  to: 'ana@example.com',
  locale: 'gl',
  variables: { link: 'https://panel.test/auth/reset#token=secret' },
};
const mailer = (token: string | null = 'token-1'): Mailer =>
  createNotifyMailer({ notifyUrl: 'http://notify:3000/', mintToken: () => Promise.resolve(token) });
const fetched = vi.spyOn(globalThis, 'fetch');
const answer = (status: number): void => {
  fetched.mockResolvedValue(new Response('{}', { status }));
};

afterEach(() => fetched.mockReset());
afterAll(() => {
  fetched.mockRestore();
});

describe('createNotifyMailer', () => {
  it('asks notify for the mail with a service token', async () => {
    answer(200);
    await mailer().send(message);
    const [url, init] = fetched.mock.calls[0] ?? [];
    expect(url).toBe('http://notify:3000/internal/notifications');
    expect(init?.headers).toMatchObject({ authorization: 'Bearer token-1' });
    expect(JSON.parse(init?.body as string)).toEqual({ channel: 'email', ...message });
  });

  it('fails when notify refuses, without the address or the link in the error', async () => {
    answer(502);
    const failure: unknown = await mailer()
      .send(message)
      .catch((error: unknown) => error);
    expect(String(failure)).toBe('Error: The mail was not sent: 502');
  });

  it('fails when identity has no client for the scope', async () => {
    answer(401);
    await expect(mailer(null).send(message)).rejects.toThrow('401');
  });
});

describe('pickLocale', () => {
  it.each([
    ['gl', 'gl'],
    ['gl-ES,gl;q=0.9', 'gl'],
    ['es-ES,gl;q=0.9', 'es'],
    ['en', 'es'],
    ['', 'es'],
    [undefined, 'es'],
  ])('reads %s as %s', (header, locale) => {
    expect(pickLocale(header)).toBe(locale);
  });
});
