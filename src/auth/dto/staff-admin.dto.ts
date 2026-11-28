import { z } from 'zod';
import type { StaffMemberRecord } from '../repositories/staff-admin.repository.js';
import type { PermissionRecord } from '../repositories/role-admin.repository.js';

export const staffIdSchema = z.guid();

export const updateStaffSchema = z
  .strictObject({
    role_id: z.guid().optional(),
    is_active: z.boolean().optional(),
  })
  .refine((body) => body.role_id !== undefined || body.is_active !== undefined);

export const staffPinSchema = z.strictObject({
  pin: z.string().max(64),
});

export const replacePermissionsSchema = z.strictObject({
  permissions: z.array(z.string().min(1).max(64)).max(100),
});

export const STAFF_ID_VALIDATION_MESSAGE = 'id must be a uuid';
export const UPDATE_STAFF_VALIDATION_MESSAGE = 'send role_id or is_active';
export const STAFF_PIN_VALIDATION_MESSAGE = 'send pin as a string';
export const REPLACE_PERMISSIONS_VALIDATION_MESSAGE = 'send permissions as a list of keys';

export interface StaffView {
  id: string;
  display_name: string;
  email: string;
  role: { id: string; key: string; name: string };
  is_active: boolean;
  has_pin: boolean;
  pin_locked: boolean;
  last_access_at: string | null;
}

export function toStaffViewDto(staff: StaffMemberRecord): StaffView {
  return {
    id: staff.id,
    display_name: staff.displayName,
    email: staff.email,
    role: { id: staff.roleId, key: staff.roleKey, name: staff.roleName },
    is_active: staff.isActive,
    has_pin: staff.hasPin,
    pin_locked: staff.pinLocked,
    last_access_at: staff.lastAccessAt?.toISOString() ?? null,
  };
}

export interface RoleView {
  id: string;
  key: string;
  name: string;
  is_system: boolean;
  permissions: string[];
}

export function toRoleViewDto(role: {
  id: string;
  key: string;
  name: string;
  isSystem: boolean;
  permissions: ReadonlyArray<string>;
}): RoleView {
  return {
    id: role.id,
    key: role.key,
    name: role.name,
    is_system: role.isSystem,
    permissions: [...role.permissions],
  };
}

export interface PermissionView {
  key: string;
  label: string;
  group: string;
  owner_locked: boolean;
}

export function toPermissionViewDto(permission: PermissionRecord): PermissionView {
  return {
    key: permission.key,
    label: permission.label,
    group: permission.group,
    owner_locked: permission.ownerLocked,
  };
}
