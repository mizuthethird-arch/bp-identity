import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { MailMessage } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures } from '../helpers/login-fixtures.js';
import {
  createSecurityStaff,
  removeSecurityUsers,
  SECURITY_PASSWORD,
  securityEmail,
} from '../helpers/security-users.js';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const ORIGIN = 'http://127.0.0.1:5283';
let nextIp = 0;

/** A new client address per request, so the per-address limits never mix into the result. */
function clientIp(): string {
  nextIp += 1;
  return `10.49.${String(Math.floor(nextIp / 250))}.${String(nextIp % 250)}`;
}
const EMAIL = securityEmail('cookies');
const CSRF = 'host-csrf-token';

let pool: DbPool;
const mails: MailMessage[] = [];

function app(): ReturnType<typeof createApp> {
  return createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN], COOKIE_NAME_PREFIX: '__Host-', COOKIE_SECURE: true },
    logger,
    pool,
    mailer: {
      send: (message: MailMessage) => {
        mails.push(message);
        return Promise.resolve();
      },
    },
  });
}

function post(path: string, body: object): request.Test {
  return request(app())
    .post(path)
    .set('Origin', ORIGIN)
    .set('Cookie', `__Host-bp_csrf=${CSRF}`)
    .set('X-CSRF-Token', CSRF)
    .set('X-Forwarded-For', clientIp())
    .send(body);
}

function setCookies(res: request.Response): string[] {
  const raw = res.headers['set-cookie'] as unknown;
  return Array.isArray(raw) ? (raw as string[]) : [];
}

function line(lines: string[], name: string): string {
  return lines.find((l) => l.startsWith(`${name}=`)) ?? '';
}

function valueOf(cookie: string): string {
  return cookie.split(';')[0]?.split('=').slice(1).join('=') ?? '';
}

let loginCookies: string[] = [];

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await createSecurityStaff(pool, EMAIL);
  const res = await post('/api/v1/staff/auth/login', {
    email: EMAIL,
    password: SECURITY_PASSWORD,
    remember_device: true,
  });
  expect(res.status).toBe(200);
  loginCookies = setCookies(res);
});

afterAll(async () => {
  await removeSecurityUsers(pool);
  await pool.end();
});

describe('T049 cookie flags with the production prefix [SEC]', () => {
  it('sets the access cookie as __Host- with Path=/, no Domain, Secure, HttpOnly', () => {
    const access = line(loginCookies, '__Host-bp_s_at');
    expect(access).toContain('Path=/;');
    expect(access).toMatch(/; Secure/);
    expect(access).toMatch(/; HttpOnly/);
    expect(access).not.toMatch(/Domain=/i);
  });

  it('sets the CSRF cookie as __Host- with Path=/, no Domain, Secure and readable by scripts', () => {
    const csrf = line(loginCookies, '__Host-bp_csrf');
    expect(csrf).toContain('Path=/;');
    expect(csrf).toMatch(/; Secure/);
    expect(csrf).not.toMatch(/HttpOnly/);
    expect(csrf).not.toMatch(/Domain=/i);
  });

  it('scopes the refresh cookie to /api/v1/staff/auth with SameSite=Strict and HttpOnly', () => {
    const refresh = line(loginCookies, 'bp_s_rt');
    expect(refresh).toContain('Path=/api/v1/staff/auth;');
    expect(refresh).toMatch(/SameSite=Strict/);
    expect(refresh).toMatch(/; HttpOnly/);
    expect(refresh).not.toMatch(/Domain=/i);
  });

  it('sets the device cookie as __Secure-bp_dev with HttpOnly and SameSite=Strict', () => {
    const device = line(loginCookies, '__Secure-bp_dev');
    expect(device).toMatch(/; Secure/);
    expect(device).toMatch(/; HttpOnly/);
    expect(device).toMatch(/SameSite=Strict/);
    expect(device).not.toMatch(/Domain=/i);
  });
});

async function everyStoredValue(): Promise<string> {
  const [tables] = await pool.query<RowDataPacket[]>('SHOW TABLES');
  const dumps: string[] = [];
  for (const table of tables) {
    const name = String(Object.values(table)[0]);
    const [rows] = await pool.query<RowDataPacket[]>(`SELECT * FROM \`${name}\``);
    dumps.push(JSON.stringify(rows));
  }
  return dumps.join('\n');
}

describe('T049 secrets are stored only as hashes [SEC]', () => {
  it('keeps no raw refresh, device or password reset token in any table', async () => {
    mails.length = 0;
    expect((await post('/api/v1/staff/auth/password/forgot', { email: EMAIL })).status).toBe(202);
    const mailTokens = mails.flatMap((m) =>
      [...String(m.variables['link']).matchAll(/token=([A-Za-z0-9_-]{20,})/g)].map(
        (x) => x[1] as string,
      ),
    );
    const secrets = [
      valueOf(line(loginCookies, 'bp_s_rt')),
      valueOf(line(loginCookies, '__Secure-bp_dev')),
      ...mailTokens,
    ];
    expect(mailTokens).toHaveLength(1);
    expect(secrets.every((secret) => secret.length >= 20)).toBe(true);

    const stored = await everyStoredValue();
    for (const secret of secrets) expect(stored).not.toContain(secret);
  });
});
