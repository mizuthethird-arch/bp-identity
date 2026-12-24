import { decodeJwt } from 'jose';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { importSigningKey } from '../../src/auth/signing-keys.js';
import { signStaffAccessToken, type StaffAccessClaims } from '../../src/auth/staff-token.js';
import { LOGIN_ORIGIN } from '../helpers/login-csrf.js';
import {
  FACTOR_COOKIE,
  SECOND_FACTOR,
  addPasskey,
  addTotp,
  fullSession,
  openLink,
  ownerSuite,
  startSecondStep,
} from '../helpers/owner-factor.js';
import { cookieLineOf, env, errorCodeOf, makeApp } from '../helpers/security-client.js';

const MINUTE = 60_000;
const CODE = { code: '123456' };
const ROUTES = [
  ['get', SECOND_FACTOR, {}],
  ['post', SECOND_FACTOR, CODE],
  ['post', `${SECOND_FACTOR}/totp`, {}],
  ['post', `${SECOND_FACTOR}/totp/confirm`, CODE],
  ['post', `${SECOND_FACTOR}/passkey/options`, {}],
  ['post', `${SECOND_FACTOR}/passkey`, { label: 'Mi móvil', response: {} }],
] as const;

const suite = ownerSuite();
let token: string;

beforeEach(async () => {
  token = (await startSecondStep(suite)).replace(`${FACTOR_COOKIE}=`, '');
});

async function statuses(value: string): Promise<number[]> {
  suite.client.useCookie(`${FACTOR_COOKIE}=${value}`);
  const answers: number[] = [];
  for (const [method, path, body] of ROUTES) {
    answers.push((await suite.client.send(method, path, body)).status);
  }
  return answers;
}

/** The same claims, signed with the real key for another audience. */
function signedFor(audience: string): Promise<string> {
  const claims = decodeJwt(token) as unknown as StaffAccessClaims;
  const config = {
    keys: env.signingKeys.map(importSigningKey),
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    audience,
    clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
  };
  return signStaffAccessToken(claims, config, 600);
}

const NOBODY = ROUTES.map(() => 401);

describe('the cookie of the second step', () => {
  it('is out of reach of scripts and lasts ten minutes', async () => {
    const line = cookieLineOf(await openLink(suite), FACTOR_COOKIE);
    expect(line).toMatch(/; HttpOnly/);
    expect(line).toMatch(/; Secure/);
    expect(line).toMatch(/; SameSite=(Lax|Strict)/);
    expect(line).toMatch(/; Max-Age=600;/);
    const { aud, iat, exp } = decodeJwt(token);
    expect(aud).toBe('staff-factor');
    expect(Number(exp) - Number(iat)).toBe(600);
  });

  it('is needed by every route', async () => {
    expect(await statuses('')).toEqual(NOBODY);
    suite.client.useCookie('');
    expect((await suite.client.send('get', SECOND_FACTOR)).status).toBe(401);
  });

  it('ends after ten minutes', async () => {
    vi.setSystemTime(Date.now() + 9 * MINUTE);
    expect((await suite.client.send('get', SECOND_FACTOR)).status).toBe(200);
    vi.setSystemTime(Date.now() + 2 * MINUTE);
    expect(await statuses(token)).toEqual(NOBODY);
  });

  it('is refused when somebody changed it', async () => {
    const [head = '', body = '', signature = ''] = token.split('.');
    expect(
      await statuses([head, body, Array.from(signature).reverse().join('')].join('.')),
    ).toEqual(NOBODY);
    const claims = Buffer.from(JSON.stringify({ ...decodeJwt(token), sub: 'x' }));
    expect(await statuses([head, claims.toString('base64url'), signature].join('.'))).toEqual(
      NOBODY,
    );
  });

  it.each(['staff', 'customer', 'service', 'pin-confirmation'])(
    'is refused when it was signed for %s',
    async (audience) => {
      expect(await statuses(await signedFor(audience))).toEqual(NOBODY);
      suite.client.useCookie(`${FACTOR_COOKIE}=${await signedFor('staff-factor')}`);
      expect((await suite.client.send('get', SECOND_FACTOR)).status).toBe(200);
    },
  );

  it('opens nothing as an access token', async () => {
    suite.client.useCookie([`bp_s_at=${token}`, `bp_c_at=${token}`].join('; '));
    for (const path of ['/staff/auth/me', '/me/mfa', '/me', '/staff', '/roles', '/devices']) {
      expect([path, (await suite.client.send('get', path)).status]).toEqual([path, 401]);
    }
    expect((await suite.client.send('post', '/me/mfa/totp')).status).toBe(401);
  });

  it('opens nothing as a refresh token', async () => {
    suite.client.useCookie(`bp_s_rt=${token}`);
    expect((await suite.client.send('post', '/staff/auth/refresh')).status).toBe(401);
  });

  it.each(ROUTES.filter(([method]) => method === 'post'))(
    '%s %s needs the CSRF token and a known origin',
    async (_method, path, body) => {
      const app = makeApp(suite.pool, { OWNER_FACTOR_EXEMPT: [] });
      const cookie = `${FACTOR_COOKIE}=${token}; bp_csrf=a`;
      const noToken = await request(app)
        .post(`/api/v1${path}`)
        .set('Origin', LOGIN_ORIGIN)
        .set('Cookie', cookie)
        .send(body);
      const elsewhere = await request(app)
        .post(`/api/v1${path}`)
        .set('Origin', 'https://evil.example')
        .set('Cookie', cookie)
        .set('X-CSRF-Token', 'a')
        .send(body);
      for (const res of [noToken, elsewhere]) {
        expect([res.status, errorCodeOf(res)]).toEqual([403, 'csrf']);
      }
    },
  );
});

describe('GET /staff/auth/second-factor', () => {
  const ask = async (): Promise<unknown> => {
    const res = await suite.client.send('get', SECOND_FACTOR);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    return res.body;
  };

  it('says what the owner can set up', async () => {
    expect(await ask()).toEqual({ step: 'setup', methods: ['totp', 'passkey'] });
  });

  it('says what the owner has now, also with an older cookie', async () => {
    const full = await fullSession(suite);
    await addTotp(full);
    expect(await ask()).toEqual({ step: 'verify', methods: ['totp', 'recovery_code'] });
    await addPasskey(full, suite.phone);
    const methods = ['totp', 'passkey', 'recovery_code'];
    expect(await ask()).toEqual({ step: 'verify', methods });
  });
});
