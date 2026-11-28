import { createHash, createHmac } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditLogger } from '../../src/audit/audit-logger.js';
import type { DbPool } from '../../src/db/pool.js';
import {
  consumePairingCode,
  insertPairingCode,
} from '../../src/auth/repositories/device-pairing.repository.js';
import { insertPairedDevice } from '../../src/auth/repositories/device.repository.js';
import {
  createDevicePairingService,
  type DevicePairingService,
} from '../../src/auth/device-pairing.service.js';

vi.mock('../../src/auth/repositories/device-pairing.repository.js', () => ({
  consumePairingCode: vi.fn(),
  insertPairingCode: vi.fn(),
}));
vi.mock('../../src/auth/repositories/device.repository.js', () => ({
  insertPairedDevice: vi.fn(),
}));

const NOW = new Date('2026-11-07T12:00:00.000Z');
const TEN_MINUTES_MS = 10 * 60 * 1000;
const PEPPER = 'test-pepper-with-enough-length-0123456789';
const VENUE_ID = '11111111-1111-1111-1111-111111111111';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const DEVICE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const conn = {
  beginTransaction: vi.fn(() => Promise.resolve()),
  commit: vi.fn(() => Promise.resolve()),
  rollback: vi.fn(() => Promise.resolve()),
  release: vi.fn(),
};
const pool = { getConnection: vi.fn(() => Promise.resolve(conn)) } as unknown as DbPool;
const record = vi.fn((): Promise<void> => Promise.resolve());
const audit: AuditLogger = { record };

function service(
  overrides: Partial<Parameters<typeof createDevicePairingService>[0]> = {},
): DevicePairingService {
  return createDevicePairingService({
    pool,
    audit,
    codePepper: PEPPER,
    now: () => NOW,
    newId: () => DEVICE_ID,
    randomToken: () => 'raw-token',
    ...overrides,
  });
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('device pairing service: createCode', () => {
  it('draws a new code when the hash is already taken, and returns the one that was stored', async () => {
    vi.mocked(insertPairingCode).mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const codes = ['000001', '000002'];
    const issued = await service({ randomCode: () => codes.shift() ?? '' }).createCode({
      venueId: VENUE_ID,
      staffId: STAFF_ID,
      kind: 'console_tablet',
      name: 'Barra',
    });

    expect(issued.code).toBe('000002');
    expect(issued.expiresAt.getTime()).toBe(NOW.getTime() + TEN_MINUTES_MS);
    expect(insertPairingCode).toHaveBeenCalledTimes(2);
    expect(vi.mocked(insertPairingCode).mock.calls[1]?.[1].codeHash).toEqual(
      createHmac('sha256', PEPPER).update('000002', 'utf8').digest(),
    );
  });

  it('gives up with an error after five taken hashes', async () => {
    vi.mocked(insertPairingCode).mockResolvedValue(false);

    await expect(
      service({ randomCode: () => '000003' }).createCode({
        venueId: VENUE_ID,
        staffId: STAFF_ID,
        kind: 'staff_phone',
        name: 'Movil',
      }),
    ).rejects.toThrow('pairing code space exhausted');
    expect(insertPairingCode).toHaveBeenCalledTimes(5);
  });
});

describe('device pairing service: pair', () => {
  it('answers code_expired and creates nothing when no code can be claimed', async () => {
    vi.mocked(consumePairingCode).mockResolvedValue(null);

    const result = await service().pair('123456');

    expect(result).toEqual({ ok: false, reason: 'code_expired' });
    expect(insertPairedDevice).not.toHaveBeenCalled();
    expect(record).not.toHaveBeenCalled();
  });

  it('stores the hash of the new token on the device and audits the pairing in the same transaction', async () => {
    vi.mocked(consumePairingCode).mockResolvedValue({
      venueId: VENUE_ID,
      kind: 'staff_phone',
      name: 'Movil',
      createdBy: STAFF_ID,
    });

    const result = await service().pair('123456');

    expect(result).toEqual({
      ok: true,
      device: { id: DEVICE_ID, name: 'Movil', kind: 'staff_phone' },
      token: 'raw-token',
    });
    expect(insertPairedDevice).toHaveBeenCalledWith(conn, {
      id: DEVICE_ID,
      venueId: VENUE_ID,
      name: 'Movil',
      kind: 'staff_phone',
      tokenHash: createHash('sha256').update('raw-token', 'utf8').digest(),
      pairedBy: STAFF_ID,
      at: NOW,
    });
    expect(record).toHaveBeenCalledWith(
      {
        type: 'device.paired',
        deviceId: DEVICE_ID,
        venueId: VENUE_ID,
        pairedBy: STAFF_ID,
        kind: 'staff_phone',
      },
      conn,
    );
    expect(conn.commit).toHaveBeenCalledTimes(1);
  });

  it('looks the code up by its keyed hash, never by the code itself', async () => {
    vi.mocked(consumePairingCode).mockResolvedValue(null);

    await service().pair('654321');

    expect(consumePairingCode).toHaveBeenCalledWith(
      conn,
      createHmac('sha256', PEPPER).update('654321', 'utf8').digest(),
      NOW,
    );
  });
});
