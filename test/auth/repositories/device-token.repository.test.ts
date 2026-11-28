import type { RowDataPacket } from 'mysql2';
import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findDeviceTokenByHash,
  insertDevice,
  insertDeviceToken,
  recordDevicePinFailure,
  resetDevicePinFailures,
  rotateDeviceToken,
} from '../../../src/auth/repositories/device-token.repository.js';

const DEVICE_ID = '44444444-4444-4444-8444-444444444444';
const VENUE_ID = '11111111-1111-1111-1111-111111111111';
const STAFF_ID = '55555555-5555-4555-8555-555555555555';
const AT = new Date('2026-05-01T10:00:00.000Z');
const EXPIRES_AT = new Date('2026-05-02T10:00:00.000Z');
const REMEMBER_EXPIRES_AT = new Date('2026-07-01T10:00:00.000Z');
const LOCK = new Date('2026-05-01T10:15:00.000Z');
const HASH = Buffer.alloc(32, 1);
const NEW_HASH = Buffer.alloc(32, 2);

interface FakePool {
  pool: DbPool;
  query: ReturnType<typeof vi.fn>;
  execute: ReturnType<typeof vi.fn>;
}

/** Answers SELECTs with the given rows and every other statement with one affected row. */
function fakePool(rows: RowDataPacket[] = []): FakePool {
  const answer = (sql: string): Promise<unknown[]> =>
    Promise.resolve(/^\s*SELECT/i.test(sql) ? [rows, []] : [{ affectedRows: 1 }, []]);
  const query = vi.fn(answer);
  const execute = vi.fn(answer);
  return { pool: { query, execute } as unknown as DbPool, query, execute };
}

function allSql(fake: FakePool): string[] {
  return [...fake.query.mock.calls, ...fake.execute.mock.calls].map(
    (call) => (call as [string, unknown[]])[0],
  );
}

describe('device-token.repository on the devices table', () => {
  describe('insertDevice', () => {
    it('inserts the device row with its kind and timestamps', async () => {
      const fake = fakePool();

      await insertDevice(fake.pool, {
        id: DEVICE_ID,
        venueId: VENUE_ID,
        kind: 'bar_tablet',
        at: AT,
      });

      const [sql, params] = fake.execute.mock.calls[0] as [string, unknown[]];
      expect(sql).toContain('INSERT INTO devices');
      expect(params).toEqual([DEVICE_ID, VENUE_ID, 'bar_tablet', AT, AT]);
    });
  });

  describe('insertDeviceToken', () => {
    it('writes the token state to the device row and never to device_tokens', async () => {
      const fake = fakePool();

      await insertDeviceToken(fake.pool, {
        deviceId: DEVICE_ID,
        tokenHash: HASH,
        expiresAt: EXPIRES_AT,
        rememberExpiresAt: REMEMBER_EXPIRES_AT,
        rememberedStaffId: STAFF_ID,
      });

      const [sql = ''] = allSql(fake);
      expect(sql).toContain('devices');
      expect(sql).not.toContain('device_tokens');
      expect(fake.execute.mock.calls[0]?.[1]).toEqual(
        expect.arrayContaining([DEVICE_ID, HASH, EXPIRES_AT, REMEMBER_EXPIRES_AT, STAFF_ID]),
      );
    });

    it('throws device_not_found when no device row is updated', async () => {
      const fake = fakePool();
      fake.execute.mockResolvedValueOnce([{ affectedRows: 0 }, []]);

      await expect(
        insertDeviceToken(fake.pool, {
          deviceId: DEVICE_ID,
          tokenHash: HASH,
          expiresAt: EXPIRES_AT,
          rememberExpiresAt: REMEMBER_EXPIRES_AT,
          rememberedStaffId: STAFF_ID,
        }),
      ).rejects.toThrow(new Error('device_not_found'));
    });
  });

  describe('rotateDeviceToken', () => {
    const PREV_VALID_UNTIL = new Date('2026-05-01T10:05:00.000Z');

    it('moves the current hash to prev_token_hash on the device row', async () => {
      const fake = fakePool();

      const rotated = await rotateDeviceToken(fake.pool, {
        deviceId: DEVICE_ID,
        newHash: NEW_HASH,
        prevValidUntil: PREV_VALID_UNTIL,
        expiresAt: EXPIRES_AT,
        rememberedStaffId: STAFF_ID,
        rememberExpiresAt: REMEMBER_EXPIRES_AT,
      });

      expect(rotated).toBe(true);
      const [sql, params] = fake.execute.mock.calls[0] as [string, unknown[]];
      expect(sql).toContain('UPDATE devices');
      expect(sql).not.toContain('device_tokens');
      expect(sql).toContain('prev_token_hash = token_hash');
      expect(params).toEqual(
        expect.arrayContaining([PREV_VALID_UNTIL, NEW_HASH, EXPIRES_AT, STAFF_ID, DEVICE_ID]),
      );
    });

    it('returns false when no device row is updated', async () => {
      const fake = fakePool();
      fake.execute.mockResolvedValueOnce([{ affectedRows: 0 }, []]);

      await expect(
        rotateDeviceToken(fake.pool, {
          deviceId: DEVICE_ID,
          newHash: NEW_HASH,
          prevValidUntil: PREV_VALID_UNTIL,
          expiresAt: EXPIRES_AT,
          rememberedStaffId: STAFF_ID,
          rememberExpiresAt: REMEMBER_EXPIRES_AT,
        }),
      ).resolves.toBe(false);
    });
  });

  describe('findDeviceTokenByHash', () => {
    it('reads the token state from devices and maps the row', async () => {
      const row = {
        device_id: DEVICE_ID,
        venue_id: VENUE_ID,
        kind: 'bar_tablet',
        name: 'Barra 1',
        revoked_at: null,
        expires_at: EXPIRES_AT,
        remember_expires_at: REMEMBER_EXPIRES_AT,
        remembered_staff_id: STAFF_ID,
        pin_locked_until: LOCK,
        staff_display_name: 'Ana',
        staff_active: 1,
        staff_email: 'ana@example.com',
      } as unknown as RowDataPacket;
      const fake = fakePool([row]);

      const record = await findDeviceTokenByHash(fake.pool, HASH, AT);

      const [sql, params] = fake.execute.mock.calls[0] as [string, unknown[]];
      expect(sql).toContain('FROM devices');
      expect(sql).not.toContain('device_tokens');
      expect(params).toEqual([HASH, HASH, AT]);
      expect(record).toEqual({
        deviceId: DEVICE_ID,
        venueId: VENUE_ID,
        kind: 'bar_tablet',
        name: 'Barra 1',
        revokedAt: null,
        expiresAt: EXPIRES_AT,
        rememberExpiresAt: REMEMBER_EXPIRES_AT,
        rememberedStaffId: STAFF_ID,
        pinLockedUntil: LOCK,
        staffDisplayName: 'Ana',
        staffActive: true,
        staffEmail: 'ana@example.com',
      });
    });

    it('returns null when no device matches the hash', async () => {
      const fake = fakePool([]);
      await expect(findDeviceTokenByHash(fake.pool, HASH, AT)).resolves.toBeNull();
    });

    it('excludes legacy rows without both expiries, applying that guard to both hash matches', async () => {
      const fake = fakePool([]);

      await findDeviceTokenByHash(fake.pool, HASH, AT);

      const [sql] = fake.execute.mock.calls[0] as [string, unknown[]];
      expect(sql).toMatch(
        /\(d\.token_hash = \?\s+OR \(d\.prev_token_hash = \? AND d\.prev_valid_until > \?\)\)/,
      );
      expect(sql).toContain('AND d.remember_expires_at IS NOT NULL AND d.expires_at IS NOT NULL');
    });
  });

  describe('recordDevicePinFailure', () => {
    it('counts on the device row and locks it when the limit is reached', async () => {
      const fake = fakePool([{ pin_failed_count: 3 } as unknown as RowDataPacket]);

      await expect(
        recordDevicePinFailure(fake.pool, { deviceId: DEVICE_ID, maxAttempts: 3, lockUntil: LOCK }),
      ).resolves.toEqual({ failures: 3, locked: true });

      const statements = allSql(fake);
      expect(statements.every((sql) => !sql.includes('device_tokens'))).toBe(true);
      expect(statements.some((sql) => sql.includes('UPDATE devices'))).toBe(true);
      expect(fake.execute.mock.calls.at(-1)?.[1]).toEqual([LOCK, DEVICE_ID]);
    });

    it('does not lock below the limit', async () => {
      const fake = fakePool([{ pin_failed_count: 1 } as unknown as RowDataPacket]);

      await expect(
        recordDevicePinFailure(fake.pool, { deviceId: DEVICE_ID, maxAttempts: 3, lockUntil: LOCK }),
      ).resolves.toEqual({ failures: 1, locked: false });

      expect(allSql(fake).some((sql) => sql.includes('pin_locked_until'))).toBe(false);
    });
  });

  describe('resetDevicePinFailures', () => {
    it('clears the counter and the lock on the device row', async () => {
      const fake = fakePool();

      await resetDevicePinFailures(fake.pool, DEVICE_ID);

      const [sql, params] = fake.execute.mock.calls[0] as [string, unknown[]];
      expect(sql).toContain('UPDATE devices');
      expect(sql).toContain('pin_failed_count = 0, pin_locked_until = NULL');
      expect(sql).not.toContain('device_tokens');
      expect(params).toEqual([DEVICE_ID]);
    });
  });
});
