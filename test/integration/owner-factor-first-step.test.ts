import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type request from 'supertest';
import { insertStaffInvitation } from '../../src/auth/repositories/staff-invitation.repository.js';
import type { Env } from '../../src/config/env.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { startFakeOidc, type FakeOidc } from '../helpers/fake-oidc.js';
import {
  addPasskey,
  addTotp,
  expectNoSession,
  expectSecondStep,
  fullSession,
  openLink,
  openSessions,
  ownerSuite,
  strictClient,
} from '../helpers/owner-factor.js';
import {
  addPerson,
  cookieOf,
  errorCodeOf,
  type TestClient,
  type TestPerson,
} from '../helpers/security-client.js';
import { codeNow } from '../helpers/totp-codes.js';

const NONCE = 'google-test-nonce-0123456789abcdef';
const NEW_PASSWORD = 'Another!Str0ng#7';
const suite = ownerSuite();
let oidc: FakeOidc;

beforeAll(async () => {
  oidc = await startFakeOidc();
});

afterAll(async () => {
  await oidc.close();
});

const appWithGoogle = (extra: Partial<Env> = {}): TestClient =>
  strictClient(suite, {
    GOOGLE_ISSUER: oidc.issuer,
    GOOGLE_CLIENT_ID: oidc.clientId,
    GOOGLE_CLIENT_SECRET: oidc.clientSecret,
    ...extra,
  });

type SignIn = (client: TestClient, person: TestPerson) => Promise<request.Response>;

const withPassword: SignIn = (client, person) =>
  client.login(person.email, { remember_device: true });

const withLink: SignIn = (client, person) => openLink(suite, client, person);

const withMailCode: SignIn = async (client, { email }) => {
  await client.send('post', '/staff/auth/magic-link', { email, remember_device: true });
  const code = suite.mails.at(-1)?.variables['code'];
  return client.send('post', '/staff/auth/magic-link/verify', { email, code });
};

const withGoogle: SignIn = async (client, { email }) => {
  const { code, codeVerifier } = oidc.authorize({
    claims: { sub: randomUUID(), email, email_verified: true, name: 'Ana', nonce: NONCE },
  });
  const body = { code, code_verifier: codeVerifier, nonce: NONCE, surface: 'panel' };
  return client.send('post', '/auth/google', body);
};

async function invited(person: TestPerson): Promise<string> {
  await suite.pool.query('UPDATE staff_members SET is_active = 0 WHERE id = ?', [person.staffId]);
  const token = randomBytes(32).toString('base64url');
  const at = new Date();
  await insertStaffInvitation(suite.pool, {
    id: randomUUID(),
    staffId: person.staffId,
    tokenHash: createHash('sha256').update(token).digest(),
    expiresAt: new Date(at.getTime() + 60_000),
    invitedBy: person.staffId,
    at,
  });
  return token;
}

const withInvitation: SignIn = async (client, person) =>
  client.send('post', '/staff/auth/invite/accept', {
    token: await invited(person),
    password: NEW_PASSWORD,
    pin: '4826',
  });

const EVERY_PATH: [string, SignIn][] = [
  ['the password', withPassword],
  ['the mail link', withLink],
  ['the mail code', withMailCode],
  ['Google', withGoogle],
  ['an invitation', withInvitation],
];
const WITHOUT_PASSWORD = EVERY_PATH.slice(1);

describe.each(EVERY_PATH)('the first step with %s', (_name, signIn) => {
  it('asks an owner without a factor to set one up, and opens no session', async () => {
    const res = await signIn(appWithGoogle(), suite.owner);
    expectSecondStep(res, 'setup', ['totp', 'passkey']);
    expect(await openSessions(suite.pool, suite.owner)).toBe(0);
  });

  it('asks an owner who only has a passkey to use it', async () => {
    await addPasskey(await fullSession(suite), suite.phone);
    const before = await openSessions(suite.pool, suite.owner);
    const res = await signIn(appWithGoogle(), suite.owner);
    expectSecondStep(res, 'verify', ['passkey', 'recovery_code']);
    expect(await openSessions(suite.pool, suite.owner)).toBe(before);
  });

  it.each(['floor', 'kitchen'] as const)('still signs in the role %s', async (role) => {
    const person = await addPerson(suite.pool, ROLE_IDS[role]);
    const res = await signIn(appWithGoogle(), person);
    expect(res.status).toBe(200);
    expect(cookieOf(res, 'bp_s_at')).toMatch(/=.+/);
    expect(cookieOf(res, 'bp_s_2fa')).toMatch(/^$|=$/);
  });

  it('still signs in an exempt owner', async () => {
    const res = await signIn(
      appWithGoogle({ OWNER_FACTOR_EXEMPT: [suite.owner.email] }),
      suite.owner,
    );
    expect(res.status).toBe(200);
    expect(cookieOf(res, 'bp_s_at')).toMatch(/=.+/);
  });
});

describe('an owner with the authenticator app', () => {
  it.each(WITHOUT_PASSWORD)('is asked for a code after %s', async (_name, signIn) => {
    await addTotp(await fullSession(suite));
    const before = await openSessions(suite.pool, suite.owner);
    const res = await signIn(appWithGoogle(), suite.owner);
    expectSecondStep(res, 'verify', ['totp', 'recovery_code']);
    expect(await openSessions(suite.pool, suite.owner)).toBe(before);
  });

  it('sends the code with the password, as before', async () => {
    const { secret, codes } = await addTotp(await fullSession(suite));
    const asked = await suite.client.login(suite.owner.email);
    expect([asked.status, errorCodeOf(asked)]).toEqual([401, 'mfa_required']);
    expect(asked.headers['set-cookie']).toBeUndefined();

    const signedIn = await suite.client.login(suite.owner.email, { code: codeNow(secret) });
    expect(signedIn.status).toBe(200);
    const recovered = await suite.client.login(suite.owner.email, { recovery_code: codes[0] });
    expect(recovered.status).toBe(200);
  });
});

describe('the other ways in', () => {
  it('takes a passkey as both steps', async () => {
    await addPasskey(await fullSession(suite), suite.phone);
    const options = await suite.client.send('post', '/auth/passkey/options');
    const response = suite.phone.get(options.body as { challenge: string });
    const res = await suite.client.send('post', '/auth/passkey', { response });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ staff_id: suite.owner.staffId, role: 'owner' });
    expect(cookieOf(res, 'bp_s_at')).toMatch(/=.+/);
  });

  it('opens nothing after a password reset', async () => {
    const { email } = suite.owner;
    await suite.client.send('post', '/staff/auth/password/forgot', { email });
    const token = suite.mails.at(-1)?.variables['link']?.split('#token=')[1];
    const body = { token, new_password: NEW_PASSWORD };
    const res = await suite.client.send('post', '/staff/auth/password/reset', body);
    expect(res.status).toBe(204);
    expectNoSession(res);
    expect(cookieOf(res, 'bp_s_2fa')).toBe('');
  });

  it('says nothing about the second step after a wrong password', async () => {
    const res = await suite.client.login(suite.owner.email, { password: 'nope' });
    expect([res.status, errorCodeOf(res)]).toEqual([401, 'invalid_credentials']);
    expect(cookieOf(res, 'bp_s_2fa')).toBe('');
  });

  it('does not count the question for a factor as a failed sign-in', async () => {
    for (let i = 0; i < 7; i += 1) {
      expect((await suite.client.login(suite.owner.email)).status).toBe(403);
    }
  });
});
