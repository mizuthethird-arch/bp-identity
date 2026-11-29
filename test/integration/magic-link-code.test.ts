import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';

// The 6-digit code that goes with the magic link. Mail is captured in memory.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF_ROUTE = '/api/v1/staff/auth/csrf';
const REQUEST = '/api/v1/staff/auth/magic-link';
const VERIFY = '/api/v1/staff/auth/magic-link/verify';
const ME = '/api/v1/staff/auth/me';
const ENCARGADO = 'encargado@example.com';
const CUSTOMER = 'customer@example.com';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  send(message: MailMessage): Promise<void> {
    this.sent.push(message);
    return Promise.resolve();
  }
}

const mailer = new CapturingMailer();
const logLines: string[] = [];
const logSink = new Writable({
  write: (chunk: Buffer, _enc, cb) => {
    logLines.push(chunk.toString('utf8'));
    cb();
  },
});
const logger = createLogger('info', logSink);

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(async () => {
  mailer.sent.length = 0;
  logLines.length = 0;
  await pool.query("DELETE FROM auth_attempts WHERE kind = 'magic_link'");
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM magic_link_codes WHERE magic_link_id IN
    (SELECT id FROM magic_links WHERE user_id IN
      (SELECT id FROM users WHERE email LIKE '%@example.com'))`,
  );
  await pool.query(
    `DELETE FROM magic_links WHERE user_id IN
    (SELECT id FROM users WHERE email LIKE '%@example.com')`,
  );
  await pool.query(`DELETE FROM devices WHERE venue_id = ?`, [VENUE_ID]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (raw === undefined) return [];
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

function cookieValue(lines: string[], name: string): string | undefined {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  if (!line) return undefined;
  return line.slice(name.length + 1).split(';')[0];
}

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

/** Simulates the 2-minute cooldown passing for one email, so a second request is allowed. */
async function passCooldown(email: string): Promise<void> {
  await pool.query(
    "DELETE FROM auth_attempts WHERE kind = 'magic_link' AND outcome = 'requested' AND subject_hash = ?",
    [createHash('sha256').update(email, 'utf8').digest('hex')],
  );
}

async function csrfToken(): Promise<string> {
  const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
  const token = cookieValue(setCookies(res), 'bp_csrf');
  if (token === undefined) throw new Error('csrf route did not set bp_csrf');
  return token;
}

async function requestLink(email: string, ip?: string): Promise<request.Response> {
  const csrf = await csrfToken();
  const req = request(makeApp())
    .post(REQUEST)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}`);
  if (ip !== undefined) req.set('X-Forwarded-For', ip);
  return req.send({ email });
}

/** The 6-digit code from the most recent email, spaces removed. */
function codeFromLatestEmail(): string {
  const message = mailer.sent[mailer.sent.length - 1];
  if (!message) throw new Error('no email was sent');
  const match = /(\d{3}) (\d{3})/.exec(message.text);
  if (!match) throw new Error('email has no code');
  const [, first = '', second = ''] = match;
  return first + second;
}

function verifyCode(email: string, code: string, ip?: string): request.Test {
  const req = request(makeApp())
    .post(VERIFY)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'verify-csrf')
    .set('Cookie', 'bp_csrf=verify-csrf');
  if (ip !== undefined) req.set('X-Forwarded-For', ip);
  return req.send({ email, code });
}

describe('the 6-digit code in the magic-link email', () => {
  it('sends only the code, and stores only a keyed hash of it', async () => {
    await requestLink(ENCARGADO);
    const code = codeFromLatestEmail();
    expect(mailer.sent[0]?.text).not.toContain('http');
    expect(mailer.sent[0]?.html).not.toMatch(/<a\b/i);
    const cells = [...(mailer.sent[0]?.html ?? '').matchAll(/class="code-digit"[^>]*>(\d)</g)];
    expect(cells.map((m) => m[1]).join('')).toBe(code);

    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT c.code_hash FROM magic_link_codes c
         JOIN magic_links l ON l.id = c.magic_link_id
         JOIN users u ON u.id = l.user_id
        WHERE u.email = ? AND l.used_at IS NULL`,
      [ENCARGADO],
    );
    const stored = rows[0]?.code_hash as Buffer;
    expect(stored.length).toBe(32);
    expect(stored.toString('utf8')).not.toContain(code);
    expect(stored.equals(createHash('sha256').update(code).digest())).toBe(false);
  });

  it('signs in with the code', async () => {
    await requestLink(ENCARGADO);
    const res = await verifyCode(ENCARGADO, codeFromLatestEmail());
    expect(res.status).toBe(200);
    expect(cookieValue(setCookies(res), 'bp_s_at')).toBeTruthy();
  });

  it('refuses the code once the link was used', async () => {
    await requestLink(ENCARGADO);
    const code = codeFromLatestEmail();
    expect((await verifyCode(ENCARGADO, code)).status).toBe(200);

    const res = await verifyCode(ENCARGADO, code);
    expect(res.status).toBe(410);
    expect(errorCode(res.body)).toBe('link_expired');
  });

  it('counts down attempts_left on wrong codes, then locks the row at the fifth', async () => {
    await requestLink(ENCARGADO);
    const real = codeFromLatestEmail();
    const wrong = real === '000000' ? '111111' : '000000';

    const left: number[] = [];
    for (let i = 0; i < 4; i += 1) {
      const res = await verifyCode(ENCARGADO, wrong);
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('invalid_code');
      left.push((res.body as { error: { attempts_left: number } }).error.attempts_left);
    }
    expect(left).toEqual([4, 3, 2, 1]);

    const fifth = await verifyCode(ENCARGADO, wrong);
    expect(fifth.status).toBe(410);
    expect(errorCode(fifth.body)).toBe('link_expired');

    const correct = await verifyCode(ENCARGADO, real);
    expect(correct.status).toBe(410);
  });

  it('answers the same 400 invalid_code for an unknown email as for a wrong code', async () => {
    const res = await verifyCode('nobody@example.com', '123456');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('invalid_code');
    expect(res.body).toHaveProperty('error.attempts_left');
  });

  it('counts down attempts_left for an unknown email exactly as for a known one [SEC]', async () => {
    const unknown = 'countdown-nobody@example.com';
    const left: number[] = [];
    for (let i = 0; i < 4; i += 1) {
      const res = await verifyCode(unknown, '123456');
      expect(res.status).toBe(400);
      left.push((res.body as { error: { attempts_left: number } }).error.attempts_left);
    }
    expect(left).toEqual([4, 3, 2, 1]);

    const fifth = await verifyCode(unknown, '123456');
    expect(fifth.status).toBe(410);
    expect(errorCode(fifth.body)).toBe('link_expired');
  });

  it('a new request restarts the countdown for an unknown email too [SEC]', async () => {
    const unknown = 'restart-nobody@example.com';
    await requestLink(unknown);
    await verifyCode(unknown, '123456');
    await verifyCode(unknown, '123456');
    await passCooldown(unknown);
    await requestLink(unknown);

    const res = await verifyCode(unknown, '123456');

    expect(res.status).toBe(400);
    expect((res.body as { error: { attempts_left: number } }).error.attempts_left).toBe(4);
  });

  it('a new request makes the old code stop working', async () => {
    await requestLink(ENCARGADO);
    const oldCode = codeFromLatestEmail();
    await passCooldown(ENCARGADO);
    await requestLink(ENCARGADO);
    const newCode = codeFromLatestEmail();

    if (oldCode !== newCode) {
      const stale = await verifyCode(ENCARGADO, oldCode);
      expect(stale.status).toBe(410);
      expect(errorCode(stale.body)).toBe('link_expired');
    }
    expect((await verifyCode(ENCARGADO, newCode)).status).toBe(200);
  });

  it('lets exactly one of two parallel verifies with the correct code sign in', async () => {
    await requestLink(ENCARGADO);
    const code = codeFromLatestEmail();
    const [first, second] = await Promise.all([
      verifyCode(ENCARGADO, code),
      verifyCode(ENCARGADO, code),
    ]);
    expect([first.status, second.status].sort()).toEqual([200, 410]);
  });

  it('strips spaces from the code before comparing', async () => {
    await requestLink(ENCARGADO);
    const code = codeFromLatestEmail();
    const spaced = `${code.slice(0, 3)} ${code.slice(3)}`;
    expect((await verifyCode(ENCARGADO, spaced)).status).toBe(200);
  });

  it('answers 429 after 20 wrong codes from one IP in 15 minutes', async () => {
    const ip = '203.0.113.7';
    for (let i = 0; i < 20; i += 1) {
      expect((await verifyCode(`unknown${String(i)}@example.com`, '123456', ip)).status).toBe(400);
    }
    const limited = await verifyCode('unknown99@example.com', '123456', ip);
    expect(limited.status).toBe(429);
    expect(errorCode(limited.body)).toBe('rate_limited');
    expect(limited.headers['retry-after']).toBe('900');
  });

  it('never writes the code or the token to the logs or to a response body', async () => {
    await requestLink(ENCARGADO);
    const code = codeFromLatestEmail();
    const wrong = await verifyCode(ENCARGADO, code === '000000' ? '111111' : '000000');
    const ok = await verifyCode(ENCARGADO, code);
    expect(wrong.status).toBe(400);
    expect(ok.status).toBe(200);

    const logs = logLines.join('');
    expect(logs).not.toContain(code);
    expect(JSON.stringify(wrong.body)).not.toContain(code);
    expect(JSON.stringify(ok.body)).not.toContain(code);
  });

  it('a customer without staff access gets the same 400 and no code is sent', async () => {
    await requestLink(CUSTOMER);
    expect(mailer.sent).toHaveLength(0);
    const res = await verifyCode(CUSTOMER, '123456');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('invalid_code');
  });
});

/** Inserts a link and its code for an email, so a known code can be checked. */
async function insertLinkWithCode(
  email: string,
  code: string,
  expiresAt: Date = new Date(Date.now() + 15 * 60 * 1000),
): Promise<void> {
  const [rows] = await pool.query<RowDataPacket[]>('SELECT id FROM users WHERE email = ?', [email]);
  const userId = String(rows[0]?.id);
  const linkId = randomUUID();
  await pool.query(
    `INSERT INTO magic_links (id, user_id, token_hash, remember_device, expires_at, created_at)
     VALUES (?, ?, ?, 0, ?, NOW(3))`,
    [linkId, userId, randomBytes(32), expiresAt],
  );
  await pool.query(
    `INSERT INTO magic_link_codes (magic_link_id, code_hash, created_at)
     VALUES (?, ?, NOW(3))`,
    [linkId, createHmac('sha256', env.MAGIC_LINK_CODE_PEPPER).update(code).digest()],
  );
}

describe('code checks that refuse without signing in', () => {
  it('refuses a correct code for a locked account with 403 no_panel_access', async () => {
    await insertLinkWithCode('locked@example.com', '424242');
    const res = await verifyCode('locked@example.com', '424242');
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');
  });

  it('refuses a correct code for a deactivated staff member with 403', async () => {
    await insertLinkWithCode('inactive_staff@example.com', '424242');
    const res = await verifyCode('inactive_staff@example.com', '424242');
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');
  });

  it('refuses a correct code after its window with 410 link_expired', async () => {
    await insertLinkWithCode(ENCARGADO, '424242', new Date(Date.now() - 1000));
    const res = await verifyCode(ENCARGADO, '424242');
    expect(res.status).toBe(410);
    expect(errorCode(res.body)).toBe('link_expired');
  });

  it('answers VALIDATION_ERROR when the body has neither a token nor an email and code', async () => {
    const res = await request(makeApp())
      .post(VERIFY)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'verify-csrf')
      .set('Cookie', 'bp_csrf=verify-csrf')
      .send({});
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers VALIDATION_ERROR for a code that is not six digits', async () => {
    const res = await verifyCode(ENCARGADO, '12345');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });
});

describe('CORS for the panel origin', () => {
  it('answers a preflight from the allowed origin with credentials allowed', async () => {
    const res = await request(makeApp())
      .options(VERIFY)
      .set('Origin', ORIGIN)
      .set('Access-Control-Request-Method', 'POST')
      .set('Access-Control-Request-Headers', 'content-type,x-csrf-token');
    expect(res.headers['access-control-allow-origin']).toBe(ORIGIN);
    expect(res.headers['access-control-allow-credentials']).toBe('true');
  });

  it('lets a credentialed verify response be read from JavaScript', async () => {
    await requestLink(ENCARGADO);
    const res = await verifyCode(ENCARGADO, codeFromLatestEmail());
    expect(res.status).toBe(200);
    expect(res.headers['access-control-allow-origin']).toBe(ORIGIN);
    expect(res.headers['access-control-allow-credentials']).toBe('true');
    expect(res.body).toHaveProperty('user');
  });

  it('a /me call with the new cookies answers 200 for the signed-in person', async () => {
    await requestLink(ENCARGADO);
    const res = await verifyCode(ENCARGADO, codeFromLatestEmail());
    const access = cookieValue(setCookies(res), 'bp_s_at') ?? '';
    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);
    expect(me.status).toBe(200);
  });
});
