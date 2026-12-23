import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RowDataPacket } from 'mysql2';
import { createPinService } from '../../src/auth/pin.service.js';
import { stepAt, totpCode } from '../../src/auth/totp.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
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

const START = new Date('2026-12-23T10:00:00Z');
const STEP_MS = 30_000;

let pool: DbPool;
let owner: TestPerson;
let client: ReturnType<typeof createClient>;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: START });
  owner = await addPerson(pool, ROLE_IDS.owner);
  client = createClient(makeApp(pool));
  await client.login(owner.email);
});

afterEach(async () => {
  vi.useRealTimers();
  await clearFactors(pool);
});

afterAll(async () => {
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (SELECT sm.id FROM staff_members sm
    JOIN users u ON u.id = sm.user_id WHERE u.email LIKE 'mfa-%')`);
  await pool.query('UPDATE sessions SET device_id = NULL');
  await pool.query('DELETE FROM devices');
  await clearLoginFixtures(pool);
  await pool.end();
});

function fromBase32(text: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = Array.from(text)
    .map((letter) => alphabet.indexOf(letter).toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
}

const codeNow = (secret: string): string => totpCode(fromBase32(secret), stepAt(new Date()));
const nextStep = (): void => {
  vi.setSystemTime(Date.now() + STEP_MS);
};
/** A code that is wrong now and in the steps around it. */
function wrongCode(secret: string): string {
  const near = [-1, 0, 1].map((step) => totpCode(fromBase32(secret), stepAt(new Date()) + step));
  return ['000000', '111111', '222222', '333333'].find((code) => !near.includes(code)) ?? '';
}

async function enrol(): Promise<string> {
  const res = await client.send('post', '/me/mfa/totp');
  expect(res.status).toBe(200);
  return (res.body as { secret: string }).secret;
}

/** Turns the authenticator on, and moves on so the next code is a new one. */
async function turnOn(): Promise<{ secret: string; recovery: string[] }> {
  const secret = await enrol();
  const res = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(secret) });
  expect(res.status).toBe(200);
  nextStep();
  return { secret, recovery: (res.body as { recovery_codes: string[] }).recovery_codes };
}

describe('turning the authenticator on', () => {
  it('tells an owner without one that it is needed, and other roles that it is not', async () => {
    const nothing = { totp_enabled: false, recovery_codes_left: 0, passkeys: [] };
    expect((await client.send('get', '/me/mfa')).body).toEqual({ required: true, ...nothing });
    const floor = await addPerson(pool, ROLE_IDS.floor);
    await client.login(floor.email);
    expect((await client.send('get', '/me/mfa')).body).toEqual({ required: false, ...nothing });
  });

  it('gives a secret, and ten recovery codes after the first right code', async () => {
    const start = await client.send('post', '/me/mfa/totp');
    const { secret, otpauth_url } = start.body as { secret: string; otpauth_url: string };
    expect(otpauth_url).toContain(`secret=${secret}`);
    expect(otpauth_url).toContain(encodeURIComponent(owner.email));
    expect(start.headers['cache-control']).toBe('no-store');

    const res = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(secret) });
    const codes = (res.body as { recovery_codes: string[] }).recovery_codes;
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) expect(code).toMatch(/^[A-Z0-9]{5}-[A-Z0-9]{5}$/);
    expect((await client.send('get', '/me/mfa')).body).toMatchObject({
      totp_enabled: true,
      recovery_codes_left: 10,
    });
    expect(await auditActions(pool, owner.userId)).toContain('mfa.enabled');
  });

  it('keeps neither the secret nor the recovery codes readable in the database', async () => {
    const { secret, recovery } = await turnOn();
    const [factors] = await pool.query<RowDataPacket[]>('SELECT secret FROM mfa_factors');
    expect((factors[0]?.['secret'] as Buffer).includes(fromBase32(secret))).toBe(false);
    const [codes] = await pool.query<RowDataPacket[]>('SELECT code_hash FROM recovery_codes');
    const stored = codes.map((row) => (row['code_hash'] as Buffer).toString('latin1')).join();
    expect(stored).not.toContain(recovery[0]?.replace('-', ''));
  });

  it('starts again with a new secret until a code is confirmed', async () => {
    const first = await enrol();
    const second = await enrol();
    const old = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(first) });
    expect([old.status, errorCodeOf(old)]).toEqual([400, 'invalid_code']);
    const good = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(second) });
    expect(good.status).toBe(200);
  });

  it('refuses a second authenticator and a second confirmation', async () => {
    const { secret } = await turnOn();
    const again = await client.send('post', '/me/mfa/totp');
    expect([again.status, errorCodeOf(again)]).toEqual([409, 'already_enabled']);
    const confirm = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(secret) });
    expect([confirm.status, errorCodeOf(confirm)]).toEqual([409, 'already_enabled']);
  });

  it('turns on once when two confirmations race', async () => {
    const code = codeNow(await enrol());
    const both = await Promise.all([
      client.send('post', '/me/mfa/totp/confirm', { code }),
      client.send('post', '/me/mfa/totp/confirm', { code }),
    ]);
    expect(both.map((res) => res.status).sort()).toEqual([200, 409]);
  });

  it('refuses a confirmation before enrolling and a malformed code', async () => {
    const early = await client.send('post', '/me/mfa/totp/confirm', { code: '123456' });
    expect([early.status, errorCodeOf(early)]).toEqual([409, 'not_enrolled']);
    const bad = await client.send('post', '/me/mfa/totp/confirm', { code: '12345a' });
    expect([bad.status, errorCodeOf(bad)]).toEqual([400, 'validation_error']);
  });

  it('refuses every change from a PIN session', async () => {
    await createPinService({ pool }).setPin(owner.staffId, '4826');
    const signedIn = await client.login(owner.email, { remember_device: true });
    const device = (signedIn.headers['set-cookie'] as unknown as string[]).find((line) =>
      line.startsWith('__Secure-bp_dev='),
    );
    client.useCookie(String(device).split(';')[0] ?? '');
    const unlocked = await client.send('post', '/staff/auth/pin', { pin: '4826' });
    expect(unlocked.body).toMatchObject({ staff_id: owner.staffId });
    client.useCookie(accessCookieOf(unlocked));
    for (const [method, path] of [
      ['post', '/me/mfa/totp'],
      ['post', '/me/mfa/totp/confirm'],
      ['post', '/me/mfa/totp/disable'],
      ['post', '/me/mfa/recovery-codes'],
      ['post', '/me/passkeys/options'],
      ['post', '/me/passkeys'],
      ['delete', '/me/passkeys/x'],
    ] as const) {
      const res = await client.send(method, path);
      expect([path, res.status, errorCodeOf(res)]).toEqual([path, 403, 'pin_session_not_allowed']);
    }
  });
});

describe('password sign-in with an authenticator', () => {
  it('asks for the code only after the right password', async () => {
    await turnOn();
    const wrong = await client.login(owner.email, { password: 'nope' });
    expect([wrong.status, errorCodeOf(wrong)]).toEqual([401, 'invalid_credentials']);
    const right = await client.login(owner.email);
    expect([right.status, errorCodeOf(right)]).toEqual([401, 'mfa_required']);
    expect(right.headers['set-cookie']).toBeUndefined();
  });

  it('signs in with a code, which works once', async () => {
    const { secret } = await turnOn();
    const code = codeNow(secret);
    expect((await client.login(owner.email, { code })).status).toBe(200);
    const replay = await client.login(owner.email, { code });
    expect([replay.status, errorCodeOf(replay)]).toEqual([401, 'invalid_code']);
    expect(await auditActions(pool, owner.userId)).toContain('login.failed');
  });

  it('lets only one of two sign-ins use the same code', async () => {
    const { secret } = await turnOn();
    const code = codeNow(secret);
    const both = await Promise.all([
      client.login(owner.email, { code }),
      client.login(owner.email, { code }),
    ]);
    expect(both.map((res) => res.status).sort()).toEqual([200, 401]);
  });

  it('recovers a lost phone with a recovery code, which works once', async () => {
    const { recovery } = await turnOn();
    const typed = String(recovery[0]).toLowerCase().replace('-', ' ');
    expect((await client.login(owner.email, { recovery_code: typed })).status).toBe(200);
    expect((await client.send('get', '/me/mfa')).body).toMatchObject({ recovery_codes_left: 9 });
    const again = await client.login(owner.email, { recovery_code: recovery[0] });
    expect([again.status, errorCodeOf(again)]).toEqual([401, 'invalid_code']);

    const off = await client.send('post', '/me/mfa/totp/disable', { recovery_code: recovery[1] });
    expect(off.status).toBe(204);
    expect((await client.login(owner.email)).status).toBe(200);
  });

  it('does not count the question for a code as a failed sign-in', async () => {
    const { secret } = await turnOn();
    for (let i = 0; i < 7; i += 1) {
      expect((await client.login(owner.email)).status).toBe(401);
    }
    expect((await client.login(owner.email, { code: codeNow(secret) })).status).toBe(200);
  });

  it('ignores a pending secret nobody confirmed', async () => {
    await enrol();
    expect((await client.login(owner.email)).status).toBe(200);
  });

  it('stops after five wrong codes, across the panel and the sign-in', async () => {
    const { secret } = await turnOn();
    for (let i = 0; i < 5; i += 1) {
      const res = await client.send('post', '/me/mfa/recovery-codes', { code: wrongCode(secret) });
      expect([res.status, errorCodeOf(res)]).toEqual([400, 'invalid_code']);
    }
    const locked = await client.send('post', '/me/mfa/totp/disable', { code: codeNow(secret) });
    expect([locked.status, errorCodeOf(locked)]).toEqual([429, 'rate_limited']);
    expect(Number(locked.headers['retry-after'])).toBeGreaterThan(0);
    const signIn = await client.login(owner.email, { code: codeNow(secret) });
    expect([signIn.status, errorCodeOf(signIn)]).toEqual([429, 'rate_limited']);

    vi.setSystemTime(Date.now() + 15 * 60 * 1000);
    expect((await client.login(owner.email, { code: codeNow(secret) })).status).toBe(200);
  });
});

describe('changing the authenticator', () => {
  it('turns it off with a code and forgets the recovery codes', async () => {
    const { secret } = await turnOn();
    const res = await client.send('post', '/me/mfa/totp/disable', { code: codeNow(secret) });
    expect(res.status).toBe(204);
    expect((await client.send('get', '/me/mfa')).body).toMatchObject({
      totp_enabled: false,
      recovery_codes_left: 0,
    });
    expect(await auditActions(pool, owner.userId)).toContain('mfa.disabled');
  });

  it('replaces the recovery codes', async () => {
    const { secret, recovery } = await turnOn();
    const res = await client.send('post', '/me/mfa/recovery-codes', { code: codeNow(secret) });
    const fresh = (res.body as { recovery_codes: string[] }).recovery_codes;
    expect(fresh).toHaveLength(10);
    expect(await auditActions(pool, owner.userId)).toContain('mfa.recovery_codes_renewed');
    const old = await client.login(owner.email, { recovery_code: recovery[0] });
    expect(old.status).toBe(401);
    expect((await client.login(owner.email, { recovery_code: fresh[0] })).status).toBe(200);
  });

  it.each(['/me/mfa/totp/disable', '/me/mfa/recovery-codes'])(
    '%s needs an authenticator and one second factor',
    async (path) => {
      const none = await client.send('post', path, { code: '123456' });
      expect([none.status, errorCodeOf(none)]).toEqual([409, 'not_enrolled']);
      for (const body of [{}, { code: '1' }, { code: '123456', recovery_code: 'ABCDE-FGHJK' }]) {
        const res = await client.send('post', path, body);
        expect([res.status, errorCodeOf(res)]).toEqual([400, 'validation_error']);
      }
    },
  );
});
