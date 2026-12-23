import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { decodeJwt } from 'jose';
import type { RowDataPacket } from 'mysql2';
import type request from 'supertest';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import {
  createAuthenticator,
  type Authenticator,
  type CreateOptions,
  type GetOptions,
} from '../helpers/authenticator.js';
import { clearLoginFixtures, seedLoginFixtures } from '../helpers/login-fixtures.js';
import { runMigrations } from '../helpers/migrate.js';
import {
  accessCookieOf,
  addPerson,
  auditActions,
  clearFactors,
  createClient,
  env,
  errorCodeOf,
  makeApp,
  type TestPerson,
} from '../helpers/security-client.js';

const ORIGIN = new URL(env.PANEL_URL).origin;
const SIX_MINUTES = 6 * 60 * 1000;
const PRESENT_ONLY = 0x01;

let pool: DbPool;
let owner: TestPerson;
let client: ReturnType<typeof createClient>;
let phone: Authenticator;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(async () => {
  owner = await addPerson(pool, ROLE_IDS.owner);
  client = createClient(makeApp(pool));
  await client.login(owner.email);
  phone = createAuthenticator(ORIGIN);
});

afterEach(async () => {
  vi.useRealTimers();
  await clearFactors(pool);
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

async function creationOptions(): Promise<CreateOptions> {
  return (await client.send('post', '/me/passkeys/options')).body as CreateOptions;
}

async function signInOptions(): Promise<GetOptions> {
  return (await client.send('post', '/auth/passkey/options')).body as GetOptions;
}

const save = (response: object, label = 'Mi móvil'): request.Test =>
  client.send('post', '/me/passkeys', { label, response });

async function register(): Promise<string> {
  const res = await save(phone.create(await creationOptions()));
  expect(res.status).toBe(201);
  return (res.body as { id: string }).id;
}

const signIn = (response: object): request.Test =>
  client.send('post', '/auth/passkey', { response });

describe('registering a passkey', () => {
  it('asks for a passkey the phone can find by itself and unlock', async () => {
    const res = await client.send('post', '/me/passkeys/options');
    expect(res.body).toMatchObject({
      rp: { id: '127.0.0.1', name: 'Bar Praza' },
      user: { name: owner.email },
      excludeCredentials: [],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
  });

  it('saves, lists and removes it', async () => {
    const id = await register();
    const listed = await client.send('get', '/me/mfa');
    expect((listed.body as { passkeys: unknown }).passkeys).toEqual([
      { id, label: 'Mi móvil', created_at: expect.any(String) as string, last_used_at: null },
    ]);
    expect(await creationOptions()).toMatchObject({ excludeCredentials: [{ id: phone.id }] });

    expect((await client.send('delete', `/me/passkeys/${id}`)).status).toBe(204);
    const gone = await client.send('delete', `/me/passkeys/${id}`);
    expect([gone.status, errorCodeOf(gone)]).toEqual([404, 'not_found']);
    const actions = await auditActions(pool, owner.userId);
    expect(actions).toEqual(expect.arrayContaining(['passkey.added', 'passkey.removed']));
  });

  it('refuses a passkey that is already registered', async () => {
    await register();
    const res = await save(phone.create(await creationOptions()));
    expect([res.status, errorCodeOf(res)]).toEqual([409, 'passkey_taken']);
  });

  it('uses each challenge once, within five minutes and for one person', async () => {
    const options = await creationOptions();
    expect((await save(phone.create(options))).status).toBe(201);
    const replay = await save(createAuthenticator(ORIGIN).create(options));
    expect([replay.status, errorCodeOf(replay)]).toEqual([400, 'invalid_passkey']);

    const ofOwner = await creationOptions();
    const other = await addPerson(pool, ROLE_IDS.floor);
    await client.login(other.email);
    expect((await save(createAuthenticator(ORIGIN).create(ofOwner))).status).toBe(400);

    const late = await creationOptions();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + SIX_MINUTES });
    expect((await save(createAuthenticator(ORIGIN).create(late))).status).toBe(400);
  });

  it('refuses another site, an unlocked device and a malformed response', async () => {
    const elsewhere = phone.create(await creationOptions(), { origin: 'https://evil.example' });
    expect((await save(elsewhere)).status).toBe(400);
    const otherHost = phone.create({ ...(await creationOptions()), rp: { id: 'evil.example' } });
    expect((await save(otherHost)).status).toBe(400);
    const notUnlocked = createAuthenticator(ORIGIN, PRESENT_ONLY).create(await creationOptions());
    expect((await save(notUnlocked)).status).toBe(400);
    expect((await save({})).status).toBe(400);
  });

  it('needs a label of 1 to 60 letters', async () => {
    for (const label of ['  ', 'x'.repeat(61)]) {
      const res = await save({}, label);
      expect([res.status, errorCodeOf(res)]).toEqual([400, 'validation_error']);
    }
  });

  it('does not remove the passkey of someone else', async () => {
    const id = await register();
    await client.login((await addPerson(pool, ROLE_IDS.owner)).email);
    expect((await client.send('delete', `/me/passkeys/${id}`)).status).toBe(404);
  });
});

describe('signing in with a passkey', () => {
  beforeEach(async () => {
    await register();
    client.useCookie('');
  });

  it('opens a panel session without a password', async () => {
    const res = await signIn(phone.get(await signInOptions()));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ staff_id: owner.staffId, role: 'owner' });
    const cookie = accessCookieOf(res);
    expect(decodeJwt(cookie.replace('bp_s_at=', ''))['amr']).toBe('passkey');

    client.useCookie(cookie);
    const mfa = await client.send('get', '/me/mfa');
    expect(mfa.body).toMatchObject({ passkeys: [{ last_used_at: expect.any(String) as string }] });
    const [events] = await pool.query<RowDataPacket[]>(
      `SELECT payload FROM outbox WHERE type = 'staff.signed_in'
        AND JSON_SEARCH(payload, 'one', 'passkey') IS NOT NULL
        AND JSON_SEARCH(payload, 'one', ?) IS NOT NULL`,
      [owner.staffId],
    );
    expect(events).toHaveLength(1);
  });

  it('works on a device whose PIN is locked', async () => {
    client.useCookie('__Secure-bp_dev=unknown');
    expect((await signIn(phone.get(await signInOptions()))).status).toBe(200);
  });

  it('names no account in the options', async () => {
    const res = await client.send('post', '/auth/passkey/options');
    expect(res.body).toMatchObject({ rpId: '127.0.0.1', userVerification: 'required' });
    expect(JSON.stringify(res.body)).not.toContain(phone.id);
  });

  it('uses each challenge once and within five minutes', async () => {
    const options = await signInOptions();
    expect((await signIn(phone.get(options))).status).toBe(200);
    const replay = await signIn(phone.get(options));
    expect([replay.status, errorCodeOf(replay)]).toEqual([401, 'invalid_passkey']);
    const late = await signInOptions();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + SIX_MINUTES });
    expect((await signIn(phone.get(late))).status).toBe(401);
  });

  it('refuses an unknown passkey, another key, another site and a made-up challenge', async () => {
    const stranger = createAuthenticator(ORIGIN);
    expect((await signIn(stranger.get(await signInOptions()))).status).toBe(401);
    const forged = { ...stranger.get(await signInOptions()), id: phone.id, rawId: phone.id };
    expect((await signIn(forged)).status).toBe(401);
    const elsewhere = phone.get(await signInOptions(), { origin: 'https://evil.example' });
    expect((await signIn(elsewhere)).status).toBe(401);
    const madeUp = phone.get({ ...(await signInOptions()), challenge: 'bWFkZS11cA' });
    expect((await signIn(madeUp)).status).toBe(401);
  });

  it('refuses a body without a passkey id', async () => {
    for (const response of [{}, { id: { credential_id: 1 } }]) {
      const res = await signIn(response);
      expect([res.status, errorCodeOf(res)]).toEqual([400, 'validation_error']);
    }
  });

  it('refuses a locked account and a person who left the team', async () => {
    await pool.query('UPDATE users SET is_locked = 1 WHERE id = ?', [owner.userId]);
    const locked = await signIn(phone.get(await signInOptions()));
    expect([locked.status, errorCodeOf(locked)]).toEqual([401, 'invalid_passkey']);

    await pool.query('UPDATE users SET is_locked = 0 WHERE id = ?', [owner.userId]);
    await pool.query('UPDATE staff_members SET is_active = 0 WHERE id = ?', [owner.staffId]);
    const left = await signIn(phone.get(await signInOptions()));
    expect([left.status, errorCodeOf(left)]).toEqual([403, 'no_panel_access']);
  });

  it('stops an address after 20 refused passkeys', async () => {
    const unknown = { id: randomUUID() };
    for (let i = 0; i < 20; i += 1) expect((await signIn(unknown)).status).toBe(401);
    expect((await signIn(unknown)).status).toBe(429);
  });
});
