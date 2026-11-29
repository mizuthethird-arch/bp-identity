import argon2 from 'argon2';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  createPinService,
  PinFormatError,
  type PinService,
  type PinVerifyResult,
} from '../../src/auth/pin.service.js';
import {
  findStaffPin,
  recordPinFailure,
  resetPinFailures,
  setStaffPinHash,
} from '../../src/auth/repositories/staff-pin.repository.js';

vi.mock('../../src/auth/repositories/staff-pin.repository.js', () => ({
  findStaffPin: vi.fn(),
  recordPinFailure: vi.fn(),
  resetPinFailures: vi.fn(),
  setStaffPinHash: vi.fn(),
}));

const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const NOW = new Date('2026-11-07T10:00:00.000Z');
const FIFTEEN_MIN_LATER = new Date('2026-11-07T10:15:00.000Z');
const REAL_PIN = '1234';
const FAKE_POOL = {} as DbPool;

let storedHash: Buffer;

beforeAll(async () => {
  storedHash = Buffer.from(await argon2.hash(REAL_PIN), 'utf8');
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.mocked(findStaffPin).mockReset();
  vi.mocked(recordPinFailure).mockReset();
  vi.mocked(resetPinFailures).mockReset();
  vi.mocked(setStaffPinHash).mockReset();
});

function pinRow(overrides: Partial<{ failedAttempts: number; lockedUntil: Date | null }> = {}): {
  staffId: string;
  pinHash: Buffer;
  failedAttempts: number;
  lockedUntil: Date | null;
} {
  return {
    staffId: STAFF_ID,
    pinHash: storedHash,
    failedAttempts: overrides.failedAttempts ?? 0,
    lockedUntil: overrides.lockedUntil ?? null,
  };
}

function service(extra: { maxAttempts?: number; lockMinutes?: number } = {}): PinService {
  return createPinService({
    pool: FAKE_POOL,
    now: (): Date => NOW,
    ...extra,
  });
}

describe('createPinService.verify', () => {
  it('returns no_pin for a staff member without a PIN and still runs argon2', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(null);
    const verifySpy = vi.spyOn(argon2, 'verify');

    const result = await service().verify(STAFF_ID, REAL_PIN);

    expect(result).toEqual({ ok: false, reason: 'no_pin' });
    expect(verifySpy).toHaveBeenCalledTimes(1);
    expect(recordPinFailure).not.toHaveBeenCalled();
    expect(resetPinFailures).not.toHaveBeenCalled();
  });

  it('uses the default now() clock when none is injected', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(null);
    const result = await createPinService({ pool: FAKE_POOL }).verify(STAFF_ID, REAL_PIN);
    expect(result).toEqual({ ok: false, reason: 'no_pin' });
  });

  it('resets failures and returns ok for the correct PIN', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 2 }));

    const result = await service().verify(STAFF_ID, REAL_PIN);

    expect(result).toEqual({ ok: true });
    expect(resetPinFailures).toHaveBeenCalledWith(FAKE_POOL, STAFF_ID, NOW);
    expect(recordPinFailure).not.toHaveBeenCalled();
  });

  it('decrements attemptsLeft on each wrong PIN (5 -> 4 -> 3 -> 2 -> 1)', async () => {
    const svc = service();
    vi.mocked(recordPinFailure)
      .mockResolvedValueOnce(1)
      .mockResolvedValueOnce(2)
      .mockResolvedValueOnce(3)
      .mockResolvedValueOnce(4);

    const results: PinVerifyResult[] = [];
    for (let i = 0; i < 4; i++) {
      vi.mocked(findStaffPin).mockResolvedValueOnce(pinRow({ failedAttempts: i }));
      results.push(await svc.verify(STAFF_ID, 'wrong'));
    }

    expect(results).toEqual([
      { ok: false, reason: 'wrong_pin', attemptsLeft: 4 },
      { ok: false, reason: 'wrong_pin', attemptsLeft: 3 },
      { ok: false, reason: 'wrong_pin', attemptsLeft: 2 },
      { ok: false, reason: 'wrong_pin', attemptsLeft: 1 },
    ]);
    // No lock is armed before the threshold.
    for (const call of vi.mocked(recordPinFailure).mock.calls) {
      expect(call[3]).toBeNull();
    }
  });

  it('locks on the 5th failure with lockedUntil = now + 15 minutes', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 4 }));
    vi.mocked(recordPinFailure).mockResolvedValue(5);

    const result = await service().verify(STAFF_ID, 'wrong');

    expect(result).toEqual({ ok: false, reason: 'locked', lockedUntil: FIFTEEN_MIN_LATER });
    expect(recordPinFailure).toHaveBeenCalledWith(FAKE_POOL, STAFF_ID, NOW, FIFTEEN_MIN_LATER);
  });

  it('honours custom maxAttempts and lockMinutes', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 1 }));
    vi.mocked(recordPinFailure).mockResolvedValue(2);

    const result = await service({ maxAttempts: 2, lockMinutes: 1 }).verify(STAFF_ID, 'wrong');

    expect(result).toEqual({
      ok: false,
      reason: 'locked',
      lockedUntil: new Date('2026-11-07T10:01:00.000Z'),
    });
  });

  it('does not check the PIN at all while locked, even when it is correct', async () => {
    const verifySpy = vi.spyOn(argon2, 'verify');
    vi.mocked(findStaffPin).mockResolvedValue(
      pinRow({ failedAttempts: 5, lockedUntil: FIFTEEN_MIN_LATER }),
    );

    const result = await service().verify(STAFF_ID, REAL_PIN);

    expect(result).toEqual({ ok: false, reason: 'locked', lockedUntil: FIFTEEN_MIN_LATER });
    expect(verifySpy).not.toHaveBeenCalled();
    expect(resetPinFailures).not.toHaveBeenCalled();
    expect(recordPinFailure).not.toHaveBeenCalled();
  });

  it('treats an expired lock as unlocked and accepts the correct PIN again', async () => {
    const expired = new Date('2026-11-07T09:59:00.000Z');
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 5, lockedUntil: expired }));

    const result = await service().verify(STAFF_ID, REAL_PIN);

    expect(result).toEqual({ ok: true });
    expect(resetPinFailures).toHaveBeenCalledWith(FAKE_POOL, STAFF_ID, NOW);
  });

  it('treats an expired lock as unlocked for a wrong PIN and counts it again', async () => {
    const expired = new Date('2026-11-07T09:59:00.000Z');
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 5, lockedUntil: expired }));
    vi.mocked(recordPinFailure).mockResolvedValue(6);

    const result = await service().verify(STAFF_ID, 'wrong');

    expect(result).toEqual({
      ok: false,
      reason: 'locked',
      lockedUntil: new Date('2026-11-07T10:30:00.000Z'),
    });
  });

  it.each([
    [6, '2026-11-07T10:30:00.000Z'],
    [7, '2026-11-07T11:00:00.000Z'],
    [8, '2026-11-07T12:00:00.000Z'],
  ])(
    'doubles the lock on each failure after the lock: failure %i locks until %s',
    async (count, until) => {
      vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: count - 1 }));
      vi.mocked(recordPinFailure).mockResolvedValue(count);

      const result = await service().verify(STAFF_ID, 'wrong');

      expect(result).toEqual({ ok: false, reason: 'locked', lockedUntil: new Date(until) });
      expect(recordPinFailure).toHaveBeenCalledWith(FAKE_POOL, STAFF_ID, NOW, new Date(until));
    },
  );

  it('never locks for longer than one day', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(pinRow({ failedAttempts: 40 }));
    vi.mocked(recordPinFailure).mockResolvedValue(41);

    const result = await service().verify(STAFF_ID, 'wrong');

    expect(result).toEqual({
      ok: false,
      reason: 'locked',
      lockedUntil: new Date('2026-11-08T10:00:00.000Z'),
    });
  });

  it('returns wrong_pin when the stored hash is malformed (argon2 throws, treated as mismatch)', async () => {
    vi.mocked(findStaffPin).mockResolvedValue({
      ...pinRow(),
      pinHash: Buffer.from('not-an-argon2-hash', 'utf8'),
    });
    vi.mocked(recordPinFailure).mockResolvedValue(1);

    const result = await service().verify(STAFF_ID, REAL_PIN);

    expect(result).toEqual({ ok: false, reason: 'wrong_pin', attemptsLeft: 4 });
  });

  it('never passes the PIN to the repository layer', async () => {
    vi.mocked(findStaffPin).mockResolvedValue(pinRow());
    vi.mocked(recordPinFailure).mockResolvedValue(1);

    await service().verify(STAFF_ID, 'wrong');

    const repoArgs = [
      ...vi.mocked(findStaffPin).mock.calls.flat(),
      ...vi.mocked(recordPinFailure).mock.calls.flat(),
    ];
    expect(repoArgs).not.toContain('wrong');
    expect(repoArgs).not.toContain(REAL_PIN);
  });
});

describe('createPinService.setPin', () => {
  it.each(['123', '123456789', 'abcd', '12a4', '', '12 34', '1.234'])(
    'rejects invalid PIN %j with PinFormatError',
    async (pin) => {
      const promise = service().setPin(STAFF_ID, pin);
      await expect(promise).rejects.toBeInstanceOf(PinFormatError);
      await expect(promise).rejects.toMatchObject({ code: 'pin_format' });
      expect(setStaffPinHash).not.toHaveBeenCalled();
    },
  );

  it.each(['1234', '12345', '123456', '1234567', '12345678'])(
    'accepts 4-8 digit PIN %s and stores an argon2 hash',
    async (pin) => {
      await service().setPin(STAFF_ID, pin);

      expect(setStaffPinHash).toHaveBeenCalledTimes(1);
      const [pool, staffId, pinHash, at] = vi.mocked(setStaffPinHash).mock.calls[0] ?? [];
      expect(pool).toBe(FAKE_POOL);
      expect(staffId).toBe(STAFF_ID);
      expect(at).toEqual(NOW);
      expect(Buffer.isBuffer(pinHash)).toBe(true);
      const digest = (pinHash as Buffer).toString('utf8');
      expect(digest.startsWith('$argon2id$')).toBe(true);
      expect(digest).not.toContain(pin);
      await expect(argon2.verify(digest, pin)).resolves.toBe(true);
    },
  );

  it('uses the default now() clock when none is injected', async () => {
    await createPinService({ pool: FAKE_POOL }).setPin(STAFF_ID, '4321');
    const [, , , at] = vi.mocked(setStaffPinHash).mock.calls[0] ?? [];
    expect(at).toBeInstanceOf(Date);
  });
});
