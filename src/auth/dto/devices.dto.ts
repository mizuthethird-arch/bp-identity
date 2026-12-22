import { z } from 'zod';
import type { DeviceListRecord } from '../repositories/device.repository.js';

/** A device seen within this window counts as online. */
const ONLINE_WINDOW_MS = 90 * 1000;

/** Config every paired device receives on heartbeat. Fixed until venue settings exist. */
export const DEVICE_CONFIG = { console_sound: true } as const;

export const createPairingCodeSchema = z.strictObject({
  kind: z.enum(['console_tablet', 'staff_phone', 'display_screen']),
  name: z.string().trim().min(1).max(80),
});

export const pairRequestSchema = z.strictObject({
  code: z.string().regex(/^[0-9]{6}$/),
});

export const deviceIdSchema = z.guid();

export const PAIRING_CODE_VALIDATION_MESSAGE =
  'send kind (console_tablet, staff_phone or display_screen) and name (1 to 80 characters)';
export const PAIR_VALIDATION_MESSAGE = 'send code as six digits';
export const DEVICE_ID_VALIDATION_MESSAGE = 'id must be a uuid';

export interface PairingCodeView {
  code: string;
  expires_at: string;
}

export function toPairingCodeDto(issued: { code: string; expiresAt: Date }): PairingCodeView {
  return { code: issued.code, expires_at: issued.expiresAt.toISOString() };
}

export interface PairedDeviceView {
  device: { id: string; name: string; kind: string };
}

export function toPairedDeviceDto(device: {
  id: string;
  name: string;
  kind: string;
}): PairedDeviceView {
  return { device: { id: device.id, name: device.name, kind: device.kind } };
}

export interface ListedDeviceView {
  id: string;
  name: string | null;
  kind: string;
  online: boolean;
  last_seen_at: string | null;
  created_at: string;
  revoked: boolean;
}

/** Connection state is derived from last_seen_at at the moment of the request. */
export function toListedDeviceDto(device: DeviceListRecord, at: Date): ListedDeviceView {
  const revoked = device.revokedAt !== null;
  const recentlySeen =
    device.lastSeenAt !== null && at.getTime() - device.lastSeenAt.getTime() < ONLINE_WINDOW_MS;
  return {
    id: device.id,
    name: device.name,
    kind: device.kind,
    online: !revoked && recentlySeen,
    last_seen_at: device.lastSeenAt?.toISOString() ?? null,
    created_at: device.createdAt.toISOString(),
    revoked,
  };
}
