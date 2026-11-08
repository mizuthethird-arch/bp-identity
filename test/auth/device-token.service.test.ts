import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  findDeviceTokenByHash,
  insertDevice,
  insertDeviceToken,
  resetDevicePinFailures,
  rotateDeviceToken,
  type DeviceTokenRecord,
} from '../../src/auth/repositories/device-token.repository.js';
import { setSessionDevice } from '../../src/auth/repositories/session.repository.js';
import {
  createDeviceTokenService,
  hashDeviceToken,
  type DeviceTokenService,
} from '../../src/auth/device-token.service.js';

vi.mock('../../src/auth/repositories/device-token.repository.js', () => ({
  findDeviceTokenByHash: vi.fn(),
  insertDevice: vi.fn(),
  insertDeviceToken: vi.fn(),
  rotateDeviceToken: vi.fn(),
  resetDevicePinFailures: vi.fn(),
}));
vi.mock('../../src/auth/repositories/session.repository.js', () => ({
  setSessionDevice: vi.fn(),
}));

const NOW = new Date('2026-11-07T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const POOL = {} as DbPool;
const VENUE_ID = '11111111-1111-1111-1111-111111111111';
const OTHER_VENUE_ID = '99999999-9999-9999-9999-999999999999';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const SESSION_ID = '5c1f0a7e-1b2c-4d3e-8f90-123456789abc';
const NEW_DEVICE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const OLD_DEVICE_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const RAW_TOKEN = 'raw-token-value';

function record(overrides: Partial<DeviceTokenRecord> = {}): DeviceTokenRecord {
  return {
    deviceId: OLD_DEVICE_ID,
    venueId: VENUE_ID,
    kind: 'panel_browser',
    name: null,
    revokedAt: null,
    expiresAt: new Date(NOW.getTime() + DAY),
    rememberExpiresAt: new Date(NOW.getTime() + 60 * DAY),
    rememberedStaffId: STAFF_ID,
    pinLockedUntil: null,
    staffDisplayName: 'Encargado Test',
    staffActive: true,
    staffEmail: 'encargado@example.com',
    ...overrides,
  };
}

function makeService(): DeviceTokenService {
  return createDeviceTokenService({
    pool: POOL,
    pins: { verify: vi.fn(), setPin: vi.fn(), resetLock: vi.fn() },
    now: () => NOW,
    newId: () => NEW_DEVICE_ID,
    randomToken: () => RAW_TOKEN,
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(findDeviceTokenByHash).mockResolvedValue(null);
});

describe('hashDeviceToken', () => {
  it('returns the SHA-256 digest of the token', () => {
    const expected = createHash('sha256').update('abc', 'utf8').digest();
    expect(hashDeviceToken('abc').equals(expected)).toBe(true);
  });
});

describe('remember', () => {
  it('creates a device and token row when the request has no device cookie', async () => {
    const service = makeService();
    const result = await service.remember({
      venueId: VENUE_ID,
      staffId: STAFF_ID,
      sessionId: SESSION_ID,
      existingToken: null,
    });

    expect(findDeviceTokenByHash).not.toHaveBeenCalled();
    expect(result).toEqual({ deviceId: NEW_DEVICE_ID, token: RAW_TOKEN });
    expect(insertDevice).toHaveBeenCalledWith(POOL, {
      id: NEW_DEVICE_ID,
      venueId: VENUE_ID,
      kind: 'panel_browser',
      at: NOW,
    });
    expect(insertDeviceToken).toHaveBeenCalledWith(POOL, {
      deviceId: NEW_DEVICE_ID,
      tokenHash: hashDeviceToken(RAW_TOKEN),
      expiresAt: new Date(NOW.getTime() + 30 * DAY),
      rememberExpiresAt: new Date(NOW.getTime() + 90 * DAY),
      rememberedStaffId: STAFF_ID,
    });
    expect(setSessionDevice).toHaveBeenCalledWith(
      POOL,
      SESSION_ID,
      NEW_DEVICE_ID,
      new Date(NOW.getTime() + 30 * DAY),
    );
    expect(rotateDeviceToken).not.toHaveBeenCalled();
  });

  it('rotates the token and keeps the device when the cookie is live for the same venue', async () => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record());
    const service = makeService();
    const result = await service.remember({
      venueId: VENUE_ID,
      staffId: STAFF_ID,
      sessionId: SESSION_ID,
      existingToken: 'old-token',
    });

    expect(result).toEqual({ deviceId: OLD_DEVICE_ID, token: RAW_TOKEN });
    expect(findDeviceTokenByHash).toHaveBeenCalledWith(POOL, hashDeviceToken('old-token'), NOW);
    expect(rotateDeviceToken).toHaveBeenCalledWith(POOL, {
      deviceId: OLD_DEVICE_ID,
      newHash: hashDeviceToken(RAW_TOKEN),
      prevValidUntil: new Date(NOW.getTime() + 60 * 1000),
      expiresAt: new Date(NOW.getTime() + 30 * DAY),
      rememberedStaffId: STAFF_ID,
      rememberExpiresAt: new Date(NOW.getTime() + 90 * DAY),
    });
    expect(insertDevice).not.toHaveBeenCalled();
    expect(setSessionDevice).toHaveBeenCalledWith(
      POOL,
      SESSION_ID,
      OLD_DEVICE_ID,
      new Date(NOW.getTime() + 30 * DAY),
    );
  });

  it.each([
    ['another venue', { venueId: OTHER_VENUE_ID }],
    ['a revoked device', { revokedAt: NOW }],
    ['an idle-expired token', { expiresAt: new Date(NOW.getTime() - 1) }],
    ['a hard-expired remembrance', { rememberExpiresAt: new Date(NOW.getTime() - 1) }],
  ])('creates a new device instead of reusing one for %s', async (_label, overrides) => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record(overrides));
    const service = makeService();
    const result = await service.remember({
      venueId: VENUE_ID,
      staffId: STAFF_ID,
      sessionId: SESSION_ID,
      existingToken: 'old-token',
    });

    expect(result.deviceId).toBe(NEW_DEVICE_ID);
    expect(rotateDeviceToken).not.toHaveBeenCalled();
    expect(insertDevice).toHaveBeenCalledTimes(1);
  });
});

describe('clearPinLock', () => {
  function serviceWithPins(): { service: DeviceTokenService; resetLock: ReturnType<typeof vi.fn> } {
    const resetLock = vi.fn();
    const service = createDeviceTokenService({
      pool: POOL,
      pins: { verify: vi.fn(), setPin: vi.fn(), resetLock },
      now: () => NOW,
    });
    return { service, resetLock };
  }

  it('clears nothing when the cookie is not a live device', async () => {
    const { service, resetLock } = serviceWithPins();
    await service.clearPinLock('unknown-token', STAFF_ID);
    expect(resetDevicePinFailures).not.toHaveBeenCalled();
    expect(resetLock).not.toHaveBeenCalled();
  });

  it('clears nothing when a different person signs in on the device', async () => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(
      record({ rememberedStaffId: 'other-staff' }),
    );
    const { service, resetLock } = serviceWithPins();
    await service.clearPinLock('live-token', STAFF_ID);
    expect(resetDevicePinFailures).not.toHaveBeenCalled();
    expect(resetLock).not.toHaveBeenCalled();
  });

  it('clears the device and the staff lock when the remembered person signs in', async () => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record());
    const { service, resetLock } = serviceWithPins();
    await service.clearPinLock('live-token', STAFF_ID);
    expect(resetDevicePinFailures).toHaveBeenCalledWith(POOL, OLD_DEVICE_ID);
    expect(resetLock).toHaveBeenCalledWith(STAFF_ID);
  });
});

describe('lookup', () => {
  it('returns the device when the token is live and a person is remembered', async () => {
    const device = record();
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(device);
    const result = await makeService().lookup(RAW_TOKEN);
    expect(result).toEqual({ ok: true, device });
  });

  it('reports revoked for an unknown token', async () => {
    const result = await makeService().lookup(RAW_TOKEN);
    expect(result).toEqual({ ok: false, reason: 'revoked' });
  });

  it.each([
    ['revoked', { revokedAt: NOW }],
    ['idle-expired', { expiresAt: new Date(NOW.getTime() - 1) }],
    ['hard-expired', { rememberExpiresAt: new Date(NOW.getTime() - 1) }],
  ])('reports revoked for a %s device', async (_label, overrides) => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record(overrides));
    const result = await makeService().lookup(RAW_TOKEN);
    expect(result).toEqual({ ok: false, reason: 'revoked' });
  });

  it('reports not_remembered when no person is remembered', async () => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record({ rememberedStaffId: null }));
    const result = await makeService().lookup(RAW_TOKEN);
    expect(result).toEqual({ ok: false, reason: 'not_remembered' });
  });

  it('reports not_remembered when the remembered staff member is inactive', async () => {
    vi.mocked(findDeviceTokenByHash).mockResolvedValue(record({ staffActive: false }));
    const result = await makeService().lookup(RAW_TOKEN);
    expect(result).toEqual({ ok: false, reason: 'not_remembered' });
  });
});
