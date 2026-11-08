import type { DeviceTokenRecord } from '../repositories/device-token.repository.js';

export interface DeviceViewDto {
  device: { name: string | null; kind: string };
  staff: { display_name: string | null; initials: string | null; email_masked: string | null };
  locked_until: string | null;
}

/**
 * Masks an address as first letter + *** + domain, e.g. m***@barpraza.gal. Returns
 * null for input that has no local part, so nothing sensitive is ever echoed back.
 */
export function maskEmail(email: string | null): string | null {
  if (email === null) {
    return null;
  }
  const at = email.indexOf('@');
  if (at < 1) {
    return null;
  }
  return `${email.charAt(0)}***${email.slice(at)}`;
}

function initialsOf(name: string | null): string | null {
  const trimmed = name?.trim() ?? '';
  return trimmed === '' ? null : trimmed.charAt(0).toUpperCase();
}

/**
 * Shape of GET /api/v1/staff/auth/device. It carries no token, device id or
 * staff id: only what the lock screen needs to show.
 */
export function toDeviceViewDto(device: DeviceTokenRecord, at: Date): DeviceViewDto {
  const locked = device.pinLockedUntil !== null && device.pinLockedUntil.getTime() > at.getTime();
  return {
    device: { name: device.name, kind: device.kind },
    staff: {
      display_name: device.staffDisplayName,
      initials: initialsOf(device.staffDisplayName),
      email_masked: maskEmail(device.staffEmail),
    },
    locked_until:
      locked && device.pinLockedUntil !== null ? device.pinLockedUntil.toISOString() : null,
  };
}
