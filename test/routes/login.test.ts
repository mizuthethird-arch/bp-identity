import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { verifySessionToken } from '../../src/auth/session-token.js';
import { runMigrations } from '../../src/db/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';

// ─── setup ──────────────────────────────────────────────────────────────────

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });

// ─── helpers ────────────────────────────────────────────────────────────────

interface ApiError {
  error: { code: string; message: string };
}

function errCode(body: unknown): string | undefined {
  return (body as ApiError | undefined)?.error.code;
}

interface LoginOk {
  user: { id: string; email: string; displayName: string };
  staff: { id: string; venueId: string; role: string };
}

function loginBody(body: unknown): LoginOk {
  return body as LoginOk;
}

// ─── happy path ─────────────────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — happy path', () => {
  it('returns 200 with user and staff envelope and sets an httpOnly session cookie', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });

    expect(res.status).toBe(200);
    const body = loginBody(res.body);
    expect(body.user.email).toBe('encargado@example.com');
    expect(body.staff).toBeDefined();

    const rawCookies = res.headers['set-cookie'];
    const cookieArr: string[] = Array.isArray(rawCookies)
      ? rawCookies
      : typeof rawCookies === 'string'
        ? [rawCookies]
        : [];
    const sid = cookieArr.find((c) => c.startsWith('sid='));
    expect(sid).toBeDefined();
    expect(sid).toMatch(/HttpOnly/i);
    expect(sid).toMatch(/SameSite=Strict/i);
  });

  it('updates last_login_at on the user row', async () => {
    await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });

    const [rows] = await pool.query('SELECT last_login_at FROM identity_users WHERE email = ?', [
      'encargado@example.com',
    ]);
    const row = (rows as Array<{ last_login_at: Date | null }>)[0];
    expect(row?.last_login_at).not.toBeNull();
  });

  it('writes a session row with surface=panel and auth_method=password', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });

    expect(res.status).toBe(200);
    const [rows] = await pool.query(
      `SELECT surface, auth_method FROM identity_sessions
       WHERE user_id = (SELECT id FROM identity_users WHERE email = ?)
       ORDER BY created_at DESC LIMIT 1`,
      ['encargado@example.com'],
    );
    const row = (rows as Array<{ surface: string; auth_method: string }>)[0];
    expect(row?.surface).toBe('panel');
    expect(row?.auth_method).toBe('password');
  });
});

// ─── validation [400] ────────────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — validation', () => {
  it('rejects missing email with 400', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(400);
    expect(errCode(res.body)).toBe('VALIDATION_ERROR');
  });

  it('rejects invalid email format with 400', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'not-an-email', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(400);
    expect(errCode(res.body)).toBe('VALIDATION_ERROR');
  });

  it('rejects missing password with 400', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com' });
    expect(res.status).toBe(400);
    expect(errCode(res.body)).toBe('VALIDATION_ERROR');
  });

  it('rejects empty password with 400', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: '' });
    expect(res.status).toBe(400);
    expect(errCode(res.body)).toBe('VALIDATION_ERROR');
  });

  it('rejects an oversized payload with 413', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .set('Content-Type', 'application/json')
      .send(JSON.stringify({ email: 'a@b.com', password: 'x'.repeat(200 * 1024) }));
    expect(res.status).toBe(413);
  });
});

// ─── wrong credentials [401] ─────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — wrong credentials [SEC]', () => {
  it('returns 401 for a correct email but wrong password', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'WrongPass!99' });
    expect(res.status).toBe(401);
    expect(errCode(res.body)).toBe('INVALID_CREDENTIALS');
  });

  it('returns 401 for an unknown email — same body as wrong password (no user enumeration)', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'nobody@example.com', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(401);
    expect(errCode(res.body)).toBe('INVALID_CREDENTIALS');
  });

  it('returns 401 for a locked account before checking staff membership', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'locked@example.com', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(401);
    expect(errCode(res.body)).toBe('INVALID_CREDENTIALS');
  });

  it('treats a corrupt stored hash as invalid credentials rather than crashing', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'badhash@example.com', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(401);
    expect(errCode(res.body)).toBe('INVALID_CREDENTIALS');
  });

  it('response body never leaks email, hash, or SQL internals [SEC]', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'WrongPass!99' });
    const text = JSON.stringify(res.body);
    expect(text).not.toMatch(/argon2|hash|SELECT|identity_|sql/i);
    expect(text).not.toContain('encargado@example.com');
  });
});

// ─── no staff membership [403] ───────────────────────────────────────────────

describe('POST /v1/staff/auth/login — no panel access [403]', () => {
  it('returns 403 for a valid user with correct credentials but no staff membership', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'customer@example.com', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(403);
    expect(errCode(res.body)).toBe('FORBIDDEN');
  });

  it('returns 403 when the staff membership exists but is_active=false', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'inactive_staff@example.com', password: 'Str0ng!Pass#1' });
    expect(res.status).toBe(403);
    expect(errCode(res.body)).toBe('FORBIDDEN');
  });
});

// ─── rate limit [SEC] ────────────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — rate limit [SEC]', () => {
  it('returns 429 after 10 requests from the same IP within a minute', async () => {
    const app = makeApp();
    const body = { email: 'nobody@example.com', password: 'bad' };
    for (let i = 0; i < 10; i++) {
      await request(app).post('/api/v1/staff/auth/login').send(body);
    }
    const res = await request(app).post('/api/v1/staff/auth/login').send(body);
    expect(res.status).toBe(429);
  });
});

// ─── JWT session cookie ──────────────────────────────────────────────────────

function sidCookieValue(setCookie: unknown): string | undefined {
  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
  const sid = cookies.find((c): c is string => typeof c === 'string' && c.startsWith('sid='));
  return sid?.slice('sid='.length).split(';')[0];
}

describe('POST /v1/staff/auth/login — JWT session [SEC]', () => {
  it('sets a sid cookie that is a JWT verifiable with JWT_SECRET', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
    const token = sidCookieValue(res.headers['set-cookie']);

    expect(token).toBeDefined();
    expect(token?.split('.')).toHaveLength(3);
    const claims = await verifySessionToken(token ?? '', env.JWT_SECRET);
    expect(claims).not.toBeNull();
    expect(claims).toMatchObject({ surface: 'panel', role: 'encargado' });
  });

  it('JWT claims match the persisted session row and the authenticated user', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
    const claims = await verifySessionToken(
      sidCookieValue(res.headers['set-cookie']) ?? '',
      env.JWT_SECRET,
    );
    const body = loginBody(res.body);

    expect(claims?.sub).toBe(body.user.id);
    expect(claims?.staffId).toBe(body.staff.id);
    expect(claims?.venueId).toBe(body.staff.venueId);

    const [rows] = await pool.query(
      'SELECT id, user_id, staff_id, expires_at FROM identity_sessions WHERE id = ?',
      [claims?.sid],
    );
    const row = (rows as Array<{ id: string; user_id: string; staff_id: string }>)[0];
    expect(row?.user_id).toBe(body.user.id);
    expect(row?.staff_id).toBe(body.staff.id);
  });

  it('a token signed with another secret is not accepted', async () => {
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
    const claims = await verifySessionToken(
      sidCookieValue(res.headers['set-cookie']) ?? '',
      'z'.repeat(48),
    );
    expect(claims).toBeNull();
  });
});

// ─── DB error path [SEC] ─────────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — database failure [SEC]', () => {
  it('surfaces a safe 500 without leaking SQL or connection details', async () => {
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool: broken });
      const res = await request(app)
        .post('/api/v1/staff/auth/login')
        .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });

      expect(res.status).toBe(500);
      expect(errCode(res.body)).toBe('INTERNAL');
      expect(JSON.stringify(res.body)).not.toMatch(/ECONNREFUSED|connect|127\.0\.0\.1|select/i);
      expect(res.text).not.toMatch(/\.ts:|at /);
    } finally {
      await broken.end();
    }
  });
});

// ─── XSS in inputs [SEC] ────────────────────────────────────────────────────

describe('POST /v1/staff/auth/login — XSS payloads [SEC]', () => {
  it('stores and returns no raw HTML in error responses', async () => {
    const xss = '<script>alert(1)</script>';
    const res = await request(makeApp())
      .post('/api/v1/staff/auth/login')
      .send({ email: `${xss}@example.com`, password: 'Str0ng!Pass#1' });
    expect(res.text).not.toContain('<script>');
    expect(res.text).not.toContain('alert(1)');
  });
});
