import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import {
  findDeviceTokenByHash,
  insertDevice,
  insertDeviceToken,
  rotateDeviceToken,
  type DeviceTokenRecord,
} from './repositories/device-token.repository.js';
import { setSessionDevice } from './repositories/session.repository.js';
import type { DeviceKind } from './repositories/device.repository.js';

const DAY_MS = 24 * 60 * 60 * 1000;

export interface DeviceTokenServiceDeps {
  pool: DbPool;
  /** Sliding idle expiry, extended on each successful use. Blueprint default 30 days. */
  idleTtlMs?: number;
  /** Hard limit for "remembered" state. Blueprint default 90 days. */
  rememberTtlMs?: number;
  /** How long a rotated token stays accepted. Blueprint default 60 seconds. */
  rotationGraceMs?: number;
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

export type DeviceLookup =
  | { ok: true; device: DeviceTokenRecord }
  /** No remembered person on this device: the client should show the email form. */
  | { ok: false; reason: 'not_remembered' }
  /** Unknown, revoked or expired: the cookie must be cleared. */
  | { ok: false; reason: 'revoked' };

export interface DeviceTokenService {
  remember(input: RememberInput): Promise<RememberedDevice>;
  lookup(token: string): Promise<DeviceLookup>;
}

export function hashDeviceToken(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest();
}

/**
 * Remembered-device tokens. The raw token only ever exists in the response cookie;
 * the database keeps its SHA-256 hash. Every write goes through here so the
 * rotation and expiry rules sit in one place.
 */
export function createDeviceTokenService(deps: DeviceTokenServiceDeps): DeviceTokenService {
  const { pool } = deps;
  const idleTtlMs = deps.idleTtlMs ?? 30 * DAY_MS;
  const rememberTtlMs = deps.rememberTtlMs ?? 90 * DAY_MS;
  const graceMs = deps.rotationGraceMs ?? 60 * 1000;
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));

  return {
    async remember(input) {
      const at = now();
      const token = randomToken();
      const tokenHash = hashDeviceToken(token);
      const expiresAt = new Date(at.getTime() + idleTtlMs);
      const rememberExpiresAt = new Date(at.getTime() + rememberTtlMs);

      const existing =
        input.existingToken === null
          ? null
          : await findDeviceTokenByHash(pool, hashDeviceToken(input.existingToken));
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

      await setSessionDevice(pool, input.sessionId, deviceId);
      return { deviceId, token };
    },

    async lookup(token) {
      const at = now();
      const device = await findDeviceTokenByHash(pool, hashDeviceToken(token));
      if (device === null || device.revokedAt !== null) {
        return { ok: false, reason: 'revoked' };
      }
      if (device.expiresAt <= at || device.rememberExpiresAt <= at) {
        return { ok: false, reason: 'revoked' };
      }
      if (device.rememberedStaffId === null || !device.staffActive) {
        return { ok: false, reason: 'not_remembered' };
      }
      return { ok: true, device };
    },
  };
}
