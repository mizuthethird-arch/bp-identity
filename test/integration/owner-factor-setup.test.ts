import { describe, expect, it } from 'vitest';
import type request from 'supertest';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { createAuthenticator, type CreateOptions } from '../helpers/authenticator.js';
import {
  ORIGIN,
  SECOND_FACTOR,
  addPasskey,
  addTotp,
  codesOf,
  expectNoSession,
  expectSecondStep,
  expectSignedIn,
  fullSession,
  nextStep,
  openSessions,
  ownerSuite,
  startSecondStep,
} from '../helpers/owner-factor.js';
import {
  accessCookieOf,
  addPerson,
  auditActions,
  errorCodeOf,
} from '../helpers/security-client.js';
import { codeNow, wrongCode } from '../helpers/totp-codes.js';

const RECOVERY_CODE = /^[A-Z0-9]{5}-[A-Z0-9]{5}$/;
const suite = ownerSuite();
const setUp = (path: string, body: object = {}): request.Test =>
  suite.client.send('post', `${SECOND_FACTOR}${path}`, body);

async function pendingSecret(): Promise<string> {
  const res = await setUp('/totp');
  expect(res.status).toBe(200);
  return (res.body as { secret: string }).secret;
}

async function pendingPasskey(): Promise<object> {
  const res = await setUp('/passkey/options');
  expect(res.status).toBe(200);
  return { label: 'Mi móvil', response: suite.phone.create(res.body as CreateOptions) };
}

function expectTenCodes(res: request.Response): void {
  expect(new Set(codesOf(res)).size).toBe(10);
  for (const code of codesOf(res)) expect(code).toMatch(RECOVERY_CODE);
}

describe('setting up the authenticator app', () => {
  it('gives the secret, and a full session with ten recovery codes', async () => {
    await startSecondStep(suite);
    const start = await setUp('/totp');
    const { secret, otpauth_url } = start.body as { secret: string; otpauth_url: string };
    expect(otpauth_url).toContain(`secret=${secret}`);
    expect(otpauth_url).toContain(encodeURIComponent(suite.owner.email));
    expect(start.headers['cache-control']).toBe('no-store');
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);

    const res = await setUp('/totp/confirm', { code: codeNow(secret) });
    expectSignedIn(res, suite.owner);
    expectTenCodes(res);
    expect(await auditActions(suite.pool, suite.owner.userId)).toContain('mfa.enabled');
    suite.client.useCookie(accessCookieOf(res));
    expect((await suite.client.send('get', '/me/mfa')).body).toMatchObject({
      required: true,
      totp_enabled: true,
      recovery_codes_left: 10,
    });

    nextStep();
    const next = await suite.client.login(suite.owner.email);
    expect([next.status, errorCodeOf(next)]).toEqual([401, 'mfa_required']);
    const signedIn = await suite.client.login(suite.owner.email, { code: codeNow(secret) });
    expect(signedIn.status).toBe(200);
  });

  it('opens nothing with a wrong code, a malformed one or before it starts', async () => {
    await startSecondStep(suite);
    const early = await setUp('/totp/confirm', { code: '123456' });
    expect([early.status, errorCodeOf(early)]).toEqual([409, 'not_enrolled']);
    const secret = await pendingSecret();
    const wrong = await setUp('/totp/confirm', { code: wrongCode(secret) });
    expect([400, 401]).toContain(wrong.status);
    expect(errorCodeOf(wrong)).toBe('invalid_code');
    const malformed = await setUp('/totp/confirm', { code: '12345a' });
    expect([malformed.status, errorCodeOf(malformed)]).toEqual([400, 'validation_error']);
    for (const res of [early, wrong, malformed]) expectNoSession(res);
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });
});

describe('setting up a passkey', () => {
  it('opens a full session with ten recovery codes, and the passkey is asked for next time', async () => {
    await startSecondStep(suite);
    const res = await setUp('/passkey', await pendingPasskey());
    expectSignedIn(res, suite.owner);
    expectTenCodes(res);
    expect(await auditActions(suite.pool, suite.owner.userId)).toContain('passkey.added');

    const next = await suite.client.login(suite.owner.email);
    expectSecondStep(next, 'verify', ['passkey', 'recovery_code']);
  });

  it('opens nothing with a response that does not verify or without a name', async () => {
    await startSecondStep(suite);
    const invalid = await setUp('/passkey', { label: 'Mi móvil', response: {} });
    expect([invalid.status, errorCodeOf(invalid)]).toEqual([400, 'invalid_passkey']);
    const unnamed = await setUp('/passkey', { ...(await pendingPasskey()), label: ' ' });
    expect([unnamed.status, errorCodeOf(unnamed)]).toEqual([400, 'validation_error']);
    for (const res of [invalid, unnamed]) expectNoSession(res);
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });

  it('does not take the passkey made for another owner', async () => {
    await startSecondStep(suite);
    const passkey = await pendingPasskey();
    const other = await addPerson(suite.pool, ROLE_IDS.owner);
    await startSecondStep(suite, suite.client, other);
    const res = await setUp('/passkey', passkey);
    expect([res.status, errorCodeOf(res)]).toEqual([400, 'invalid_passkey']);
  });
});

describe('the setup of an owner who already has a factor', () => {
  const refuseEverySetup = async (): Promise<void> => {
    for (const [path, body] of [
      ['/totp', {}],
      ['/totp/confirm', { code: '123456' }],
      ['/passkey/options', {}],
      ['/passkey', { label: 'Mi móvil', response: {} }],
    ] as const) {
      const res = await setUp(path, body);
      expect([path, res.status]).toEqual([path, 409]);
      expectNoSession(res);
    }
  };

  it('is refused with the authenticator app on', async () => {
    await addTotp(await fullSession(suite));
    await startSecondStep(suite);
    await refuseEverySetup();
  });

  it('is refused with a passkey', async () => {
    await addPasskey(await fullSession(suite), suite.phone);
    await startSecondStep(suite);
    await refuseEverySetup();
  });

  it('is refused with an older cookie, also when it had already started', async () => {
    await startSecondStep(suite);
    const secret = await pendingSecret();
    const passkey = await pendingPasskey();
    await addPasskey(await fullSession(suite), createAuthenticator(ORIGIN));
    expect((await setUp('/totp/confirm', { code: codeNow(secret) })).status).toBe(409);
    expect((await setUp('/passkey', passkey)).status).toBe(409);
    await refuseEverySetup();
  });

  it('is refused with the cookie of a finished setup', async () => {
    await startSecondStep(suite);
    const res = await setUp('/totp/confirm', { code: codeNow(await pendingSecret()) });
    expect(res.status).toBe(200);
    await refuseEverySetup();
  });

  it('ends one of two setups that finish at the same time', async () => {
    await startSecondStep(suite);
    const secret = await pendingSecret();
    const passkey = await pendingPasskey();
    const both = await Promise.all([
      setUp('/totp/confirm', { code: codeNow(secret) }),
      setUp('/passkey', passkey),
    ]);
    expect(both.map((res) => res.status).sort()).toEqual([200, 409]);
    expect(await openSessions(suite.pool, suite.owner)).toBe(1);
  });
});

describe('a person who changed during the setup', () => {
  it.each([
    ['left the team', 'UPDATE staff_members SET is_active = 0 WHERE user_id = ?'],
    [
      'is no longer an owner',
      `UPDATE staff_members SET role_id = '${ROLE_IDS.floor}' WHERE user_id = ?`,
    ],
  ])('gets no session when they %s', async (_name, change) => {
    await startSecondStep(suite);
    const secret = await pendingSecret();
    const passkey = await pendingPasskey();
    await suite.pool.query(change, [suite.owner.userId]);
    for (const res of [
      await setUp('/totp/confirm', { code: codeNow(secret) }),
      await setUp('/passkey', passkey),
    ]) {
      expect([401, 403]).toContain(res.status);
      expectNoSession(res);
    }
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });
});
