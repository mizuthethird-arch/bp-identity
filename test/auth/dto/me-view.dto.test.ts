import { describe, expect, it } from 'vitest';
import { toMeViewDto, type MeViewInput } from '../../../src/auth/dto/me-view.dto.js';

const input: MeViewInput = {
  staffId: '0b8f5c1e-2a44-4c55-9a77-1f3e5d6c7b80',
  displayName: 'Ana Ruiz',
  roleKey: 'owner',
  roleLabel: 'Propietaria',
  permissions: ['reports.view', 'staff.manage'],
  hasPin: false,
  expiresAt: new Date('2026-12-10T12:00:00.000Z'),
};

describe('toMeViewDto', () => {
  it('answers exactly the StaffMe fields of the identity contract', () => {
    expect(toMeViewDto(input)).toEqual({
      staff_id: '0b8f5c1e-2a44-4c55-9a77-1f3e5d6c7b80',
      display_name: 'Ana Ruiz',
      role: 'owner',
      role_name: 'Propietaria',
      permissions: ['reports.view', 'staff.manage'],
      has_pin: false,
      expires_at: '2026-12-10T12:00:00.000Z',
    });
  });

  it('copies the permissions so the body never shares the cached list', () => {
    const body = toMeViewDto(input);
    expect(body.permissions).not.toBe(input.permissions);
  });
});
