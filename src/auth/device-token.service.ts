import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import {
  findDeviceTokenByHash,
  insertDevice,
  insertDeviceToken,
  recordDevicePinFailure,
  resetDevicePinFailures,
  rotateDeviceToken,
  type DeviceTokenRecord,
} from './repositories/device-token.repository.js';
import { revokeSessionsByDevice, setSessionDevice } from './repositories/session.repository.js';
import { revokeDevice, touchDevice, type DeviceKind } from './repositories/device.repository.js';
import type { PinService } from './pin.service.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;

export interface DeviceTokenServiceDeps {
  pool: DbPool;
  /** Verifies the remembered person's PIN. The staff-level lock lives there. */
  pins: PinService;
  /** Sliding idle expiry, extended on each successful use. Blueprint default 30 days. */
  idleTtlMs?: number;
  /** Hard limit for "remembered" state. Blueprint default 90 days. */
  rememberTtlMs?: number;
  /** How long a rotated token stays accepted. Blueprint default 60 seconds. */
  rotationGraceMs?: number;
  /** Fixed lifetime of a session opened from this device. Refresh never extends it. */
  sessionCapMs?: number;
  /** Wrong PINs on one device before it locks. Blueprint default 5. */
  maxPinAttempts?: number;
  /** Device PIN lockout length. Blueprint default 15 minutes. */
  pinLockMs?: number;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string;
}

export interface RememberInput {
  venueId: string;
  staffId: string;
  sessionId: string;
  /** The raw bp_dev value the request carried, or null. */
  existingToken: string | null;
}

export interface RememberedDevice {
  deviceId: string;
  /** Raw token for the Set-Cookie header only. Never stored or returned in a body. */
  token: string;
}

/** A device whose token is live and which has a remembered person. */
export type LiveDevice = DeviceTokenRecord & { rememberedStaffId: string };

export type DeviceLookup =
  | { ok: true; device: LiveDevice }
  /** No remembered person on this device: the client should show the email form. */
  | { ok: false; reason: 'not_remembered' }
  /** Unknown, revoked or expired: the cookie must be cleared. */
  | { ok: false; reason: 'revoked' };

export type DeviceUnlockResult =
  | { ok: true; device: LiveDevice; token: string }
  | { ok: false; reason: 'not_remembered' | 'revoked' | 'no_pin' }
  | { ok: false; reason: 'locked'; lockedUntil: Date }
  | { ok: false; reason: 'wrong_pin'; attemptsLeft: number };

export interface DeviceTokenService {
  remember(input: RememberInput): Promise<RememberedDevice>;
  lookup(token: string): Promise<DeviceLookup>;
  unlock(token: string, pin: string): Promise<DeviceUnlockResult>;
  /** Links a session to the device and fixes its lifetime at the session cap. */
  bindSession(sessionId: string, deviceId: string): Promise<void>;
  /**
   * After a successful password sign-in by the remembered person, clears the device
   * and staff PIN locks. Another person signing in clears nothing.
   */
  clearPinLock(token: string, staffId: string): Promise<void>;
  /** Revokes the device and its sessions. Unknown or already revoked tokens do nothing. */
  forget(token: string): Promise<void>;
}

export function hashDeviceToken(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest();
}

/**
 * Remembered-device tokens. The raw token only ever exists in the response cookie;
 * the database keeps its SHA-256 hash. Every write goes through here so the
 * rotation, expiry and lockout rules sit in one place.
 */
export function createDeviceTokenService(deps: DeviceTokenServiceDeps): DeviceTokenService {
  const { pool, pins } = deps;
  const idleTtlMs = deps.idleTtlMs ?? 30 * DAY_MS;
  const rememberTtlMs = deps.rememberTtlMs ?? 90 * DAY_MS;
  const graceMs = deps.rotationGraceMs ?? MINUTE_MS;
  const sessionCapMs = deps.sessionCapMs ?? 30 * DAY_MS;
  const maxPinAttempts = deps.maxPinAttempts ?? 5;
  const pinLockMs = deps.pinLockMs ?? 15 * MINUTE_MS;
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));

  async function lookupAt(token: string, at: Date): Promise<DeviceLookup> {
    const device = await findDeviceTokenByHash(pool, hashDeviceToken(token), at);
    if (device === null || device.revokedAt !== null) {
      return { ok: false, reason: 'revoked' };
    }
    if (device.expiresAt <= at || device.rememberExpiresAt <= at) {
      return { ok: false, reason: 'revoked' };
    }
    const staffId = device.rememberedStaffId;
    if (staffId === null || !device.staffActive) {
      return { ok: false, reason: 'not_remembered' };
    }
    return { ok: true, device: { ...device, rememberedStaffId: staffId } };
  }

  async function bindSession(sessionId: string, deviceId: string): Promise<void> {
    await setSessionDevice(pool, sessionId, deviceId, new Date(now().getTime() + sessionCapMs));
  }

  return {
    bindSession,

    async remember(input) {
      const at = now();
      const token = randomToken();
      const tokenHash = hashDeviceToken(token);
      const expiresAt = new Date(at.getTime() + idleTtlMs);
      const rememberExpiresAt = new Date(at.getTime() + rememberTtlMs);

      const existing =
        input.existingToken === null
          ? null
          : await findDeviceTokenByHash(pool, hashDeviceToken(input.existingToken), at);
      const reusable =
        existing !== null &&
        existing.venueId === input.venueId &&
        existing.revokedAt === null &&
        existing.expiresAt > at &&
        existing.rememberExpiresAt > at;

      let deviceId: string;
      if (existing !== null && reusable) {
        deviceId = existing.deviceId;
        await rotateDeviceToken(pool, {
          deviceId,
          newHash: tokenHash,
          prevValidUntil: new Date(at.getTime() + graceMs),
          expiresAt,
          rememberedStaffId: input.staffId,
          rememberExpiresAt,
        });
      } else {
        deviceId = newId();
        const kind: DeviceKind = 'panel_browser';
        await insertDevice(pool, { id: deviceId, venueId: input.venueId, kind, at });
        await insertDeviceToken(pool, {
          deviceId,
          tokenHash,
          expiresAt,
          rememberExpiresAt,
          rememberedStaffId: input.staffId,
        });
      }

      await bindSession(input.sessionId, deviceId);
      return { deviceId, token };
    },

    lookup(token) {
      return lookupAt(token, now());
    },

    async clearPinLock(token, staffId) {
      const found = await lookupAt(token, now());
      if (!found.ok || found.device.rememberedStaffId !== staffId) {
        return;
      }
      await resetDevicePinFailures(pool, found.device.deviceId);
      await pins.resetLock(staffId);
    },

    async forget(token) {
      const at = now();
      // Matches the previous hash inside its grace window too, so a rotated cookie
      // can still forget its device.
      const record = await findDeviceTokenByHash(pool, hashDeviceToken(token), at);
      if (record === null || record.revokedAt !== null) {
        return;
      }
      await revokeDevice(pool, record.deviceId, at);
      await revokeSessionsByDevice(pool, record.deviceId, at);
    },

    async unlock(token, pin) {
      const at = now();
      const found = await lookupAt(token, at);
      if (!found.ok) {
        return found;
      }
      const { device } = found;
      if (device.pinLockedUntil !== null && device.pinLockedUntil > at) {
        // A correct PIN during an active lock is still refused, and never checked.
        return { ok: false, reason: 'locked', lockedUntil: device.pinLockedUntil };
      }

      const verdict = await pins.verify(device.rememberedStaffId, pin);
      if (verdict.ok) {
        await resetDevicePinFailures(pool, device.deviceId);
        const newToken = randomToken();
        await rotateDeviceToken(pool, {
          deviceId: device.deviceId,
          newHash: hashDeviceToken(newToken),
          prevValidUntil: new Date(at.getTime() + graceMs),
          expiresAt: new Date(at.getTime() + idleTtlMs),
          rememberedStaffId: device.rememberedStaffId,
          rememberExpiresAt: device.rememberExpiresAt,
        });
        await touchDevice(pool, device.deviceId, at);
        return { ok: true, device, token: newToken };
      }
      if (verdict.reason === 'no_pin') {
        return { ok: false, reason: 'no_pin' };
      }

      // Every failed check counts against the device, including attempts made while
      // the person is already locked by the staff-level counter.
      const lockUntil = new Date(at.getTime() + pinLockMs);
      const { failures, locked } = await recordDevicePinFailure(pool, {
        deviceId: device.deviceId,
        maxAttempts: maxPinAttempts,
        lockUntil,
      });
      if (locked) {
        return { ok: false, reason: 'locked', lockedUntil: lockUntil };
      }
      if (verdict.reason === 'locked') {
        return { ok: false, reason: 'locked', lockedUntil: verdict.lockedUntil };
      }
      return { ok: false, reason: 'wrong_pin', attemptsLeft: maxPinAttempts - failures };
    },
  };
}
