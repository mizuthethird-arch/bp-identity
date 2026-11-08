import { describe, expect, it } from 'vitest';
import { maskEmail, toDeviceViewDto } from '../../../src/auth/dto/device-view.dto.js';
import type { DeviceTokenRecord } from '../../../src/auth/repositories/device-token.repository.js';

const NOW = new Date('2026-11-07T12:00:00.000Z');

function device(overrides: Partial<DeviceTokenRecord> = {}): DeviceTokenRecord {
  return {
    deviceId: 'device-1',
    venueId: 'venue-1',
    kind: 'panel_browser',
    name: 'Tablet barra',
    revokedAt: null,
    expiresAt: new Date(NOW.getTime() + 1000),
    rememberExpiresAt: new Date(NOW.getTime() + 1000),
    rememberedStaffId: 'staff-1',
    pinLockedUntil: null,
    staffDisplayName: 'marta',
    staffActive: true,
    staffEmail: 'marta@barpraza.gal',
    ...overrides,
  };
}

describe('maskEmail', () => {
  it('keeps the first letter and the domain', () => {
    expect(maskEmail('marta@barpraza.gal')).toBe('m***@barpraza.gal');
  });

  it('returns null for a missing address', () => {
    expect(maskEmail(null)).toBeNull();
  });

  it('returns null when there is no local part', () => {
    expect(maskEmail('@barpraza.gal')).toBeNull();
    expect(maskEmail('no-at-sign')).toBeNull();
  });
});

describe('toDeviceViewDto', () => {
  it('builds the view with initials and no identifiers', () => {
    expect(toDeviceViewDto(device(), NOW)).toEqual({
      device: { name: 'Tablet barra', kind: 'panel_browser' },
      staff: { display_name: 'marta', initials: 'M', email_masked: 'm***@barpraza.gal' },
      locked_until: null,
    });
  });

  it('reports locked_until while the device PIN lockout is in the future', () => {
    const lockedUntil = new Date(NOW.getTime() + 60_000);
    const view = toDeviceViewDto(device({ pinLockedUntil: lockedUntil }), NOW);
    expect(view.locked_until).toBe(lockedUntil.toISOString());
  });

  it('reports no lockout once the lockout has passed', () => {
    const view = toDeviceViewDto(device({ pinLockedUntil: new Date(NOW.getTime() - 1) }), NOW);
    expect(view.locked_until).toBeNull();
  });

  it('returns null initials for a blank display name', () => {
    const view = toDeviceViewDto(device({ staffDisplayName: '   ' }), NOW);
    expect(view.staff.initials).toBeNull();
  });

  it('returns null name and staff fields when they are absent', () => {
    const view = toDeviceViewDto(
      device({ name: null, staffDisplayName: null, staffEmail: null }),
      NOW,
    );
    expect(view.device.name).toBeNull();
    expect(view.staff).toEqual({ display_name: null, initials: null, email_masked: null });
  });
});
