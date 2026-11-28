import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findActiveDeviceById,
  revokeDevice,
  touchDevice,
} from '../../../src/auth/repositories/device.repository.js';
import {
  countRecentFailures,
  recordAuthAttempt,
} from '../../../src/auth/repositories/auth-attempt.repository.js';
import {
  findStaffPin,
  recordPinFailure,
  resetPinFailures,
  setStaffPinHash,
} from '../../../src/auth/repositories/staff-pin.repository.js';

interface FakePool {
  pool: DbPool;
  query: ReturnType<typeof vi.fn>;
  execute: ReturnType<typeof vi.fn>;
}

function makeFakePool(
  queryResult: unknown[] = [[], []],
  executeResult: unknown[] = [{ affectedRows: 1 }, []],
): FakePool {
  const query = vi.fn().mockResolvedValue(queryResult);
  const execute = vi.fn().mockResolvedValue(executeResult);
  const pool = { query, execute } as unknown as DbPool;
  return { pool, query, execute };
}

function callOf(mock: ReturnType<typeof vi.fn>): { sql: string; params: unknown[] } {
  const [sql, params] = mock.mock.calls[0] as [string, unknown[]];
  return { sql, params };
}

const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const DEVICE_ID = '44444444-4444-4444-8444-444444444444';
const VENUE_ID = '11111111-1111-1111-1111-111111111111';
const AT = new Date('2026-11-07T10:00:00.000Z');
const LOCK = new Date('2026-11-07T10:15:00.000Z');
const HASH = Buffer.from('$argon2id$v=19$m=65536,t=3,p=4$salt$hash', 'utf8');
const SETTER_ID = '66666666-6666-4666-8666-666666666666';

describe('staff-pin.repository', () => {
  describe('findStaffPin', () => {
    it('maps a row to a StaffPinRecord and queries by staff_id', async () => {
      const row = {
        staff_id: STAFF_ID,
        pin_hash: HASH,
        failed_count: 3,
        locked_until: LOCK,
      } as unknown as RowDataPacket;
      const fake = makeFakePool([[row], []]);

      await expect(findStaffPin(fake.pool, STAFF_ID)).resolves.toEqual({
        staffId: STAFF_ID,
        pinHash: HASH,
        failedAttempts: 3,
        lockedUntil: LOCK,
      });

      const { sql, params } = callOf(fake.query);
      expect(sql).toContain('FROM staff_pins');
      expect(sql).toContain('WHERE staff_id = ?');
      expect(sql).toContain('LIMIT 1');
      expect(params).toEqual([STAFF_ID]);
    });

    it('maps a missing locked_until to null and coerces failed_count to number', async () => {
      const row = {
        staff_id: STAFF_ID,
        pin_hash: HASH,
        failed_count: '0',
      } as unknown as RowDataPacket;
      const fake = makeFakePool([[row], []]);

      const record = await findStaffPin(fake.pool, STAFF_ID);
      expect(record?.lockedUntil).toBeNull();
      expect(record?.failedAttempts).toBe(0);
    });

    it('returns null when no row matches', async () => {
      const fake = makeFakePool([[], []]);
      await expect(findStaffPin(fake.pool, STAFF_ID)).resolves.toBeNull();
    });
  });

  describe('recordPinFailure', () => {
    it('increments the counter, sets the lock, then returns the re-read count', async () => {
      const countRow = { failed_count: 5 } as unknown as RowDataPacket;
      const fake = makeFakePool([[countRow], []]);

      await expect(recordPinFailure(fake.pool, STAFF_ID, AT, LOCK)).resolves.toBe(5);

      const update = callOf(fake.execute);
      expect(update.sql).toContain('UPDATE staff_pins');
      expect(update.sql).toContain('failed_count = failed_count + 1');
      expect(update.sql).toContain('locked_until = ?');
      expect(update.params).toEqual([LOCK, AT, STAFF_ID]);

      const select = callOf(fake.query);
      expect(select.sql).toContain('SELECT failed_count');
      expect(select.params).toEqual([STAFF_ID]);
    });

    it('passes a null lock through when the threshold is not reached', async () => {
      const countRow = { failed_count: 1 } as unknown as RowDataPacket;
      const fake = makeFakePool([[countRow], []]);

      await expect(recordPinFailure(fake.pool, STAFF_ID, AT, null)).resolves.toBe(1);
      expect(callOf(fake.execute).params).toEqual([null, AT, STAFF_ID]);
    });

    it('returns 0 if the row vanished between UPDATE and SELECT', async () => {
      const fake = makeFakePool([[], []]);
      await expect(recordPinFailure(fake.pool, STAFF_ID, AT, null)).resolves.toBe(0);
    });
  });

  describe('resetPinFailures', () => {
    it('zeroes the counter and clears the lock', async () => {
      const fake = makeFakePool();
      await resetPinFailures(fake.pool, STAFF_ID, AT);

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('UPDATE staff_pins');
      expect(sql).toContain('failed_count = 0');
      expect(sql).toContain('locked_until = NULL');
      expect(sql).toContain('WHERE staff_id = ?');
      expect(params).toEqual([AT, STAFF_ID]);
    });
  });

  describe('setStaffPinHash', () => {
    it('upserts the hash with placeholders in order', async () => {
      const fake = makeFakePool();
      await setStaffPinHash(fake.pool, STAFF_ID, HASH, AT);

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('INSERT INTO staff_pins');
      expect(sql).toContain('ON DUPLICATE KEY UPDATE');
      expect(sql).toContain('pin_hash = VALUES(pin_hash)');
      expect(params).toEqual([STAFF_ID, HASH, AT, AT, null]);
    });

    it('stores set_at and the id of the person who set the PIN', async () => {
      const fake = makeFakePool();
      await setStaffPinHash(fake.pool, STAFF_ID, HASH, AT, SETTER_ID);

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('set_at');
      expect(sql).toContain('set_by');
      expect(params).toEqual(expect.arrayContaining([STAFF_ID, HASH, AT, SETTER_ID]));
    });

    it('leaves set_by null when no setter is given', async () => {
      const fake = makeFakePool();
      await setStaffPinHash(fake.pool, STAFF_ID, HASH, AT);

      const { params } = callOf(fake.execute);
      expect(params).toContain(null);
      expect(params).not.toContain(SETTER_ID);
    });
  });
});

describe('device.repository', () => {
  describe('findActiveDeviceById', () => {
    it('maps the row to a DeviceRecord and filters out revoked devices in SQL', async () => {
      const row = {
        id: DEVICE_ID,
        venue_id: VENUE_ID,
        kind: 'bar_tablet',
        revoked_at: null,
      } as unknown as RowDataPacket;
      const fake = makeFakePool([[row], []]);

      await expect(findActiveDeviceById(fake.pool, DEVICE_ID)).resolves.toEqual({
        id: DEVICE_ID,
        venueId: VENUE_ID,
        kind: 'bar_tablet',
        revokedAt: null,
      });

      const { sql, params } = callOf(fake.query);
      expect(sql).toContain('FROM devices');
      expect(sql).toContain('WHERE id = ? AND revoked_at IS NULL');
      expect(params).toEqual([DEVICE_ID]);
    });

    it('keeps a present revoked_at value', async () => {
      const row = {
        id: DEVICE_ID,
        venue_id: VENUE_ID,
        kind: 'staff_phone',
        revoked_at: AT,
      } as unknown as RowDataPacket;
      const fake = makeFakePool([[row], []]);

      const device = await findActiveDeviceById(fake.pool, DEVICE_ID);
      expect(device?.revokedAt).toEqual(AT);
      expect(device?.kind).toBe('staff_phone');
    });

    it('returns null when no active device matches', async () => {
      const fake = makeFakePool([[], []]);
      await expect(findActiveDeviceById(fake.pool, DEVICE_ID)).resolves.toBeNull();
    });
  });

  describe('revokeDevice', () => {
    it('returns true when exactly one row is affected', async () => {
      const header = { affectedRows: 1 } as unknown as ResultSetHeader;
      const fake = makeFakePool([[], []], [header, []]);

      await expect(revokeDevice(fake.pool, DEVICE_ID, AT)).resolves.toBe(true);

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('UPDATE devices');
      expect(sql).toContain('SET revoked_at = ?');
      expect(sql).toContain('revoked_at IS NULL');
      expect(params).toEqual([AT, DEVICE_ID]);
    });

    it('returns false when no row is affected (already revoked or unknown)', async () => {
      const header = { affectedRows: 0 } as unknown as ResultSetHeader;
      const fake = makeFakePool([[], []], [header, []]);
      await expect(revokeDevice(fake.pool, DEVICE_ID, AT)).resolves.toBe(false);
    });
  });

  describe('touchDevice', () => {
    it('updates last_seen_at only for non-revoked devices', async () => {
      const fake = makeFakePool();
      await touchDevice(fake.pool, DEVICE_ID, AT);

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('UPDATE devices');
      expect(sql).toContain('SET last_seen_at = ?');
      expect(sql).toContain('revoked_at IS NULL');
      expect(params).toEqual([AT, DEVICE_ID]);
    });
  });
});

describe('auth-attempt.repository', () => {
  describe('recordAuthAttempt', () => {
    it('inserts an attempt with a generated id and params in column order', async () => {
      const fake = makeFakePool();
      const ipHash = Buffer.alloc(32, 9);

      await recordAuthAttempt(fake.pool, {
        kind: 'pin',
        subjectKey: STAFF_ID,
        ipHash,
        outcome: 'fail_wrong_pin',
        at: AT,
      });

      const { sql, params } = callOf(fake.execute);
      expect(sql).toContain('INSERT INTO auth_attempts');
      expect(sql).toContain('UUID()');
      expect(params).toEqual(['pin', STAFF_ID, ipHash, 'fail_wrong_pin', AT, 0]);
    });

    it('passes null subject and ip through as null', async () => {
      const fake = makeFakePool();

      await recordAuthAttempt(fake.pool, {
        kind: 'refresh',
        subjectKey: null,
        ipHash: null,
        outcome: 'success',
        at: AT,
      });

      expect(callOf(fake.execute).params).toEqual(['refresh', null, null, 'success', AT, 1]);
    });

    it('does not write the venue, device or method columns', async () => {
      const fake = makeFakePool();

      await recordAuthAttempt(fake.pool, {
        kind: 'pin',
        subjectKey: STAFF_ID,
        ipHash: null,
        outcome: 'success',
        at: AT,
      });

      const { sql, params } = callOf(fake.execute);
      expect(sql).not.toContain('venue_id');
      expect(sql).not.toContain('device_id');
      expect(sql).not.toContain('method');
      expect(params).toEqual(['pin', STAFF_ID, null, 'success', AT, 1]);
    });

    it('sets success 1 only when the outcome is exactly success', async () => {
      const fake = makeFakePool();

      await recordAuthAttempt(fake.pool, {
        kind: 'login',
        subjectKey: STAFF_ID,
        ipHash: null,
        outcome: 'ok',
        at: AT,
      });

      expect(callOf(fake.execute).params).toEqual(['login', STAFF_ID, null, 'ok', AT, 0]);
    });

    it('stores success 0 for a failure outcome', async () => {
      const fake = makeFakePool();

      await recordAuthAttempt(fake.pool, {
        kind: 'login',
        subjectKey: STAFF_ID,
        ipHash: null,
        outcome: 'fail_password',
        at: AT,
      });

      const { params } = callOf(fake.execute);
      expect(params).toEqual(['login', STAFF_ID, null, 'fail_password', AT, 0]);
    });
  });

  describe('countRecentFailures', () => {
    it('counts failed outcomes for the subject since the cutoff', async () => {
      const fake = makeFakePool([[{ total: 3 } as unknown as RowDataPacket], []]);

      await expect(countRecentFailures(fake.pool, STAFF_ID, AT)).resolves.toBe(3);

      const { sql, params } = callOf(fake.query);
      expect(sql).toContain('COUNT(*)');
      expect(sql).toContain("subject_hash = ? AND created_at >= ? AND outcome LIKE 'fail%'");
      expect(params).toEqual([STAFF_ID, AT]);
    });

    it('coerces a string count to a number', async () => {
      const fake = makeFakePool([[{ total: '7' } as unknown as RowDataPacket], []]);
      await expect(countRecentFailures(fake.pool, STAFF_ID, AT)).resolves.toBe(7);
    });

    it('returns 0 when the aggregate yields no row', async () => {
      const fake = makeFakePool([[], []]);
      await expect(countRecentFailures(fake.pool, STAFF_ID, AT)).resolves.toBe(0);
    });
  });
});
