import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { importSigningKey } from '../../src/auth/signing-keys.js';
import {
  signStaffAccessToken,
  verifyStaffAccessToken,
  type StaffTokenConfig,
} from '../../src/auth/staff-token.js';

// End-to-end staff auth flow against a real MySQL. No mocks for repositories,
// services, cookies, the request context or the audit logger.

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const PASSWORD = 'Str0ng!Pass#1';
const LOGIN = '/api/v1/staff/auth/login';
const ME = '/api/v1/staff/auth/me';
const REFRESH = '/api/v1/staff/auth/refresh';
const LOGOUT = '/api/v1/staff/auth/logout';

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
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

/** Returns the raw Set-Cookie header lines, or [] when absent. */
function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (raw === undefined) return [];
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

/** Extracts a named cookie value from the Set-Cookie lines. */
function cookieValue(lines: string[], name: string): string | undefined {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  if (!line) return undefined;
  return line.slice(name.length + 1).split(';')[0];
}

/** Builds a Cookie request header from name/value pairs. */
function cookieHeader(pairs: Record<string, string>): string {
  return Object.entries(pairs)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

const ORIGIN = 'http://127.0.0.1:5283';

async function login(): Promise<{
  access: string;
  refresh: string;
  csrf: string;
  lines: string[];
}> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email: 'encargado@example.com', password: PASSWORD });
  const lines = setCookies(res);
  return {
    access: cookieValue(lines, 'bp_s_at') ?? '',
    refresh: cookieValue(lines, 'bp_s_rt') ?? '',
    csrf: cookieValue(lines, 'bp_csrf') ?? '',
    lines,
  };
}

/** Cookie + Origin + CSRF header triple that the double-submit check expects. */
function csrfHeaders(cookies: Record<string, string>, token: string): Record<string, string> {
  return {
    Cookie: cookieHeader(cookies),
    Origin: ORIGIN,
    'X-CSRF-Token': token,
  };
}

describe('staff login flow (integration)', () => {
  it('sets bp_s_at and bp_s_rt with the required attributes (assert on raw Set-Cookie)', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: PASSWORD });

    expect(res.status).toBe(200);
    const lines = setCookies(res);
    const access = lines.find((l) => l.startsWith('bp_s_at=')) ?? '';
    const refresh = lines.find((l) => l.startsWith('bp_s_rt=')) ?? '';

    expect(access).toMatch(/; Path=\//);
    expect(access).toMatch(/; Max-Age=900/);
    expect(access).toMatch(/; HttpOnly/);
    expect(access).toMatch(/; SameSite=Lax/i);
    expect(access).not.toMatch(/Domain=/i);

    expect(refresh).toMatch(/; Path=\/api\/v1\/staff\/auth/);
    expect(refresh).toMatch(/; Max-Age=43200/);
    expect(refresh).toMatch(/; HttpOnly/);
    expect(refresh).toMatch(/; SameSite=Strict/i);
    expect(refresh).not.toMatch(/Domain=/i);
  });

  it('returns 401 for a correct email with the wrong password (same body as unknown email)', async () => {
    const wrong = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: 'WrongPass!99' });
    const unknown = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: 'nobody-here@example.com', password: PASSWORD });

    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body).toEqual(unknown.body);
  });

  it('returns 403 and no cookies for a valid user without staff membership', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: 'customer@example.com', password: PASSWORD });
    expect(res.status).toBe(403);
    expect(setCookies(res)).toEqual([]);
  });

  it('accepts an email with surrounding whitespace and mixed case', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: '  Encargado@Example.COM ', password: PASSWORD });
    expect(res.status).toBe(200);
  });
});

describe('me / refresh / logout (integration)', () => {
  it('GET /me returns 200 with a valid access cookie and 401 without one', async () => {
    const { access } = await login();

    const ok = await request(makeApp())
      .get(ME)
      .set('Cookie', cookieHeader({ bp_s_at: access }));
    expect(ok.status).toBe(200);
    expect(ok.headers['cache-control']).toBe('no-store');
    const okBody = ok.body as { role: string };
    expect(okBody.role).toBe('owner');

    const none = await request(makeApp()).get(ME);
    expect(none.status).toBe(401);
    const noneBody = none.body as { error: { code: string } };
    expect(noneBody.error.code).toBe('session_expired');
  });

  it('refresh rotates the token and reuse of the old token revokes the session', async () => {
    const first = await login();
    const app = makeApp();

    const rotated = await request(app)
      .post(REFRESH)
      .set(csrfHeaders({ bp_s_rt: first.refresh, bp_csrf: first.csrf }, first.csrf));
    expect(rotated.status).toBe(204);
    const rotatedLines = setCookies(rotated);
    const newRefresh = cookieValue(rotatedLines, 'bp_s_rt') ?? '';
    const newCsrf = cookieValue(rotatedLines, 'bp_csrf') ?? '';
    expect(newRefresh).not.toBe(first.refresh);

    const reuse = await request(app)
      .post(REFRESH)
      .set(csrfHeaders({ bp_s_rt: first.refresh, bp_csrf: first.csrf }, first.csrf));
    expect(reuse.status).toBe(401);
    const reuseBody = reuse.body as { error: { code: string } };
    expect(reuseBody.error.code).toBe('refresh_reuse');

    // The family was revoked, so the rotated token no longer works either.
    const after = await request(app)
      .post(REFRESH)
      .set(csrfHeaders({ bp_s_rt: newRefresh, bp_csrf: newCsrf }, newCsrf));
    expect(after.status).toBe(401);
  });

  it('rejects a refresh from a foreign Origin or with a mismatched CSRF token', async () => {
    const { refresh, csrf } = await login();
    const app = makeApp();

    const badOrigin = await request(app)
      .post(REFRESH)
      .set({
        Cookie: cookieHeader({ bp_s_rt: refresh, bp_csrf: csrf }),
        Origin: 'https://evil.example',
        'X-CSRF-Token': csrf,
      });
    expect(badOrigin.status).toBe(403);
    const badOriginBody = badOrigin.body as { error: { code: string } };
    expect(badOriginBody.error.code).toBe('csrf');

    const badToken = await request(app)
      .post(REFRESH)
      .set({
        Cookie: cookieHeader({ bp_s_rt: refresh, bp_csrf: csrf }),
        Origin: ORIGIN,
        'X-CSRF-Token': 'not-the-token',
      });
    expect(badToken.status).toBe(403);

    const missingToken = await request(app)
      .post(REFRESH)
      .set({ Cookie: cookieHeader({ bp_s_rt: refresh, bp_csrf: csrf }), Origin: ORIGIN });
    expect(missingToken.status).toBe(403);
  });

  it('logout clears all three cookies and the old access token is rejected immediately', async () => {
    const { access, refresh, csrf } = await login();
    const app = makeApp();

    const out = await request(app)
      .post(LOGOUT)
      .set(csrfHeaders({ bp_s_at: access, bp_s_rt: refresh, bp_csrf: csrf }, csrf));
    expect(out.status).toBe(204);
    const cleared = setCookies(out);
    for (const name of ['bp_s_at', 'bp_s_rt', 'bp_csrf']) {
      expect(cleared.some((l) => l.startsWith(`${name}=;`) && l.includes('Max-Age=0'))).toBe(true);
    }

    const replay = await request(app)
      .get(ME)
      .set('Cookie', cookieHeader({ bp_s_at: access }));
    expect(replay.status).toBe(401);
  });

  it('logout works with only the refresh cookie, after the access token expired', async () => {
    const { refresh, csrf } = await login();
    const app = makeApp();

    const out = await request(app)
      .post(LOGOUT)
      .set(csrfHeaders({ bp_s_rt: refresh, bp_csrf: csrf }, csrf));
    expect(out.status).toBe(204);
  });
});

describe('cookie scoping and routing (integration)', () => {
  it('serves staff auth only under /api/v1 and returns 404 for the unprefixed path', async () => {
    const res = await request(makeApp())
      .post('/v1/staff/auth/login')
      .send({ email: 'encargado@example.com', password: PASSWORD });
    expect(res.status).toBe(404);
  });
});

const ACCESS_TTL_SECONDS = 900;

function staffTokenConfig(): StaffTokenConfig {
  return {
    keys: env.signingKeys.map(importSigningKey),
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE_STAFF,
    clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
  };
}

describe('refresh edge cases (integration)', () => {
  it('refuses a refresh without a refresh cookie, clears cookies and returns 401', async () => {
    const { csrf } = await login();
    const res = await request(makeApp())
      .post(REFRESH)
      .set({ Cookie: cookieHeader({ bp_csrf: csrf }), Origin: ORIGIN, 'X-CSRF-Token': csrf });

    expect(res.status).toBe(401);
    expect((res.body as { error: { code: string } }).error.code).toBe('session_expired');
    expect(setCookies(res).some((l) => l.startsWith('bp_s_rt=;'))).toBe(true);
  });

  it('refuses a refresh when the session was revoked, even with a valid refresh token', async () => {
    const { refresh, csrf } = await login();
    await pool.query(
      `UPDATE sessions SET revoked_at = NOW()
        WHERE user_id = (SELECT id FROM users WHERE email = ?) AND revoked_at IS NULL`,
      ['encargado@example.com'],
    );

    const res = await request(makeApp())
      .post(REFRESH)
      .set(csrfHeaders({ bp_s_rt: refresh, bp_csrf: csrf }, csrf));
    expect(res.status).toBe(401);
    expect((res.body as { error: { code: string } }).error.code).toBe('session_expired');
  });

  it('refuses a refresh when the staff membership was deactivated after login', async () => {
    const { refresh, csrf } = await login();
    await pool.query(
      `UPDATE staff_members SET is_active = 0
        WHERE user_id = (SELECT id FROM users WHERE email = ?)`,
      ['encargado@example.com'],
    );
    try {
      const res = await request(makeApp())
        .post(REFRESH)
        .set(csrfHeaders({ bp_s_rt: refresh, bp_csrf: csrf }, csrf));
      expect(res.status).toBe(401);
      expect((res.body as { error: { code: string } }).error.code).toBe('session_expired');
    } finally {
      await pool.query(
        `UPDATE staff_members SET is_active = 1
          WHERE user_id = (SELECT id FROM users WHERE email = ?)`,
        ['encargado@example.com'],
      );
    }
  });

  it('surfaces a safe 500 when the database is unavailable during refresh [SEC]', async () => {
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool: broken });
      const res = await request(app)
        .post(REFRESH)
        .set(csrfHeaders({ bp_s_rt: 'any-token', bp_csrf: 'tok' }, 'tok'));
      expect(res.status).toBe(500);
      expect((res.body as { error: { code: string } }).error.code).toBe('internal');
      expect(res.text).not.toMatch(/ECONNREFUSED|127\.0\.0\.1|\.ts:/);
    } finally {
      await broken.end();
    }
  });
});

describe('me edge cases (integration)', () => {
  it('refuses /me when the user was soft-deleted after login', async () => {
    const { access } = await login();
    await pool.query(`UPDATE users SET deleted_at = NOW() WHERE email = ?`, [
      'encargado@example.com',
    ]);
    try {
      const res = await request(makeApp())
        .get(ME)
        .set('Cookie', cookieHeader({ bp_s_at: access }));
      expect(res.status).toBe(403);
      expect((res.body as { error: { code: string } }).error.code).toBe('no_panel_access');
    } finally {
      await pool.query(`UPDATE users SET deleted_at = NULL WHERE email = ?`, [
        'encargado@example.com',
      ]);
    }
  });

  it('keeps the device id out of the body when the access token carries a dev claim', async () => {
    const { access } = await login();
    const claims = await verifyStaffAccessToken(access, staffTokenConfig());
    if (!claims) throw new Error('login did not issue a valid access token');
    const withDevice = await signStaffAccessToken(
      { ...claims, dev: 'device-1' },
      staffTokenConfig(),
      ACCESS_TTL_SECONDS,
    );

    const res = await request(makeApp())
      .get(ME)
      .set('Cookie', cookieHeader({ bp_s_at: withDevice }));
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('device');
    expect(JSON.stringify(res.body)).not.toContain('device-1');
  });
});

describe('logout edge cases (integration)', () => {
  it('returns 204 and clears cookies when only the access cookie is sent', async () => {
    const { access, csrf } = await login();
    const res = await request(makeApp())
      .post(LOGOUT)
      .set({
        Cookie: cookieHeader({ bp_s_at: access, bp_csrf: csrf }),
        Origin: ORIGIN,
        'X-CSRF-Token': csrf,
      });
    expect(res.status).toBe(204);
    expect(setCookies(res).some((l) => l.startsWith('bp_s_rt=;'))).toBe(true);
  });

  it('returns 401 when neither session cookie is sent', async () => {
    const { csrf } = await login();
    const res = await request(makeApp())
      .post(LOGOUT)
      .set({ Cookie: cookieHeader({ bp_csrf: csrf }), Origin: ORIGIN, 'X-CSRF-Token': csrf });
    expect(res.status).toBe(401);
  });

  it('returns 204 for an unknown refresh token and still clears cookies', async () => {
    const { csrf } = await login();
    const res = await request(makeApp())
      .post(LOGOUT)
      .set(csrfHeaders({ bp_s_rt: 'unknown-token', bp_csrf: csrf }, csrf));
    expect(res.status).toBe(204);
    expect(setCookies(res).some((l) => l.startsWith('bp_s_rt=;'))).toBe(true);
  });

  it('surfaces a safe 500 when the database is unavailable during logout [SEC]', async () => {
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool: broken });
      const res = await request(app)
        .post(LOGOUT)
        .set(csrfHeaders({ bp_s_rt: 'any-token', bp_csrf: 'tok' }, 'tok'));
      expect(res.status).toBe(500);
      expect((res.body as { error: { code: string } }).error.code).toBe('internal');
      expect(res.text).not.toMatch(/ECONNREFUSED|127\.0\.0\.1|\.ts:/);
    } finally {
      await broken.end();
    }
  });
});
