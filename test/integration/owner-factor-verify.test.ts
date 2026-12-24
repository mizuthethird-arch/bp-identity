import { describe, expect, it } from 'vitest';
import type request from 'supertest';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { OWNER_LOCKED_PERMISSIONS } from '../../src/auth/permissions.js';
import {
  SECOND_FACTOR,
  addPasskey,
  addTotp,
  expectNoSession,
  expectSignedIn,
  fullSession,
  nextStep,
  openSessions,
  ownerSuite,
  startSecondStep,
} from '../helpers/owner-factor.js';
import { accessCookieOf, errorCodeOf } from '../helpers/security-client.js';
import { codeNow, wrongCode } from '../helpers/totp-codes.js';

const suite = ownerSuite();
const verify = (body: object): request.Test => suite.client.send('post', SECOND_FACTOR, body);

async function ownerWithTotp(): Promise<{ secret: string; codes: string[] }> {
  const factor = await addTotp(await fullSession(suite));
  await startSecondStep(suite);
  return factor;
}

describe('the second step of an owner with a factor', () => {
  it('opens a full session with a code of the app', async () => {
    const { secret } = await ownerWithTotp();
    const res = await verify({ code: codeNow(secret) });
    expectSignedIn(res, suite.owner);
    const { permissions } = res.body as { permissions: string[] };
    expect(permissions).toEqual(expect.arrayContaining([...OWNER_LOCKED_PERMISSIONS]));

    suite.client.useCookie(accessCookieOf(res));
    expect((await suite.client.send('get', '/staff')).status).toBe(200);
    expect((await suite.client.send('post', '/me/passkeys/options')).status).toBe(200);
  });

  it('takes each recovery code once', async () => {
    const { codes } = await ownerWithTotp();
    expectSignedIn(await verify({ recovery_code: codes[0] }), suite.owner);
    await startSecondStep(suite);
    const again = await verify({ recovery_code: codes[0] });
    expect([again.status, errorCodeOf(again)]).toEqual([401, 'invalid_code']);
    expectNoSession(again);
    expectSignedIn(await verify({ recovery_code: codes[1] }), suite.owner);
  });

  it('takes a recovery code from an owner who only has a passkey', async () => {
    const { codes } = await addPasskey(await fullSession(suite), suite.phone);
    await startSecondStep(suite);
    const app = await verify({ code: '123456' });
    expect(app.status).toBeGreaterThanOrEqual(400);
    expectNoSession(app);
    expectSignedIn(await verify({ recovery_code: codes[0] }), suite.owner);
    await startSecondStep(suite);
    expect((await verify({ recovery_code: codes[0] })).status).toBe(401);
  });

  it('does not take the same code of the app twice', async () => {
    const { secret } = await ownerWithTotp();
    const code = codeNow(secret);
    expectSignedIn(await verify({ code }), suite.owner);
    await startSecondStep(suite);
    expect((await verify({ code })).status).toBe(401);
    nextStep();
    expectSignedIn(await verify({ code: codeNow(secret) }), suite.owner);
  });

  it('lets one of two requests use the same code', async () => {
    const { codes } = await ownerWithTotp();
    const both = await Promise.all([
      verify({ recovery_code: codes[0] }),
      verify({ recovery_code: codes[0] }),
    ]);
    expect(both.map((res) => res.status).sort()).toEqual([200, 401]);
  });

  it('refuses a wrong code and opens nothing', async () => {
    const { secret } = await ownerWithTotp();
    const before = await openSessions(suite.pool, suite.owner);
    const res = await verify({ code: wrongCode(secret) });
    expect([res.status, errorCodeOf(res)]).toEqual([401, 'invalid_code']);
    expectNoSession(res);
    expect(await openSessions(suite.pool, suite.owner)).toBe(before);
  });

  it('stops after five wrong codes, across this step and the password sign-in', async () => {
    const { secret, codes } = await ownerWithTotp();
    for (let i = 0; i < 5; i += 1) {
      expect((await verify({ code: wrongCode(secret) })).status).toBe(401);
    }
    for (const body of [{ code: codeNow(secret) }, { recovery_code: codes[0] }]) {
      const locked = await verify(body);
      expect([locked.status, errorCodeOf(locked)]).toEqual([429, 'rate_limited']);
      expect(Number(locked.headers['retry-after'])).toBeGreaterThan(0);
    }
    const signIn = await suite.client.login(suite.owner.email, { code: codeNow(secret) });
    expect(signIn.status).toBe(429);
  });

  it('needs exactly one well-formed code', async () => {
    const { secret, codes } = await ownerWithTotp();
    const both = { code: codeNow(secret), recovery_code: codes[0] };
    for (const body of [{}, { code: '1' }, { code: 123456 }, { recovery_code: 'x' }, both]) {
      const res = await verify(body);
      expect([res.status, errorCodeOf(res)]).toEqual([400, 'validation_error']);
    }
  });

  it.each([
    ['left the team', 'UPDATE staff_members SET is_active = 0 WHERE user_id = ?'],
    [
      'is no longer an owner',
      `UPDATE staff_members SET role_id = '${ROLE_IDS.floor}' WHERE user_id = ?`,
    ],
    ['has a locked account', 'UPDATE users SET is_locked = 1 WHERE id = ?'],
  ])('refuses a right code when the person %s meanwhile', async (_name, change) => {
    const { secret } = await ownerWithTotp();
    await suite.pool.query(change, [suite.owner.userId]);
    const before = await openSessions(suite.pool, suite.owner);
    const res = await verify({ code: codeNow(secret) });
    expect([401, 403]).toContain(res.status);
    expectNoSession(res);
    expect(await openSessions(suite.pool, suite.owner)).toBe(before);
  });
});

describe('the second step of an owner without a factor', () => {
  it('cannot be passed with a made-up code', async () => {
    await startSecondStep(suite);
    for (const body of [{ code: '123456' }, { recovery_code: 'ABCDE-FGHJK' }]) {
      const res = await verify(body);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expectNoSession(res);
    }
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });

  it('cannot be passed with an authenticator nobody confirmed', async () => {
    await startSecondStep(suite);
    const start = await suite.client.send('post', `${SECOND_FACTOR}/totp`);
    const { secret } = start.body as { secret: string };
    const res = await verify({ code: codeNow(secret) });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expectNoSession(res);
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });
});
