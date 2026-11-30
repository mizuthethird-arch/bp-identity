import argon2 from 'argon2';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction, type Db } from '../db/transaction.js';
import { ROLE_OWNER } from './permissions.js';
import { checkNewPin, type PinProblem } from './pin-policy.js';
import { findRoleOfVenue } from './repositories/role-admin.repository.js';
import {
  lockStaffOfVenue,
  listStaffOfVenue,
  lockActiveOwnerIds,
  revokeRefreshTokensOfStaff,
  revokeSessionsOfStaff,
  softDeleteStaffMember,
  listSwitchablePeople,
  unlinkRememberedDevices,
  type SwitchablePerson,
  updateStaffMember,
  type StaffMemberRecord,
} from './repositories/staff-admin.repository.js';
import { setStaffPinHash } from './repositories/staff-pin.repository.js';

export interface StaffAdminServiceDeps {
  pool: DbPool;
  audit: AuditLogger;
  now?: () => Date;
}

export interface UpdateStaffInput {
  venueId: string;
  actorStaffId: string;
  actorRoleKey: string;
  staffId: string;
  roleId: string | undefined;
  isActive: boolean | undefined;
}

export interface SetStaffPinInput {
  venueId: string;
  actorStaffId: string;
  actorRoleKey: string;
  staffId: string;
  pin: string;
}

export interface RemoveStaffInput {
  venueId: string;
  actorStaffId: string;
  actorRoleKey: string;
  staffId: string;
}

export type UpdateStaffResult =
  | { ok: true; staff: StaffMemberRecord }
  | { ok: false; reason: 'staff_not_found' | 'role_not_found' | 'last_owner' | 'forbidden' };

export type SetStaffPinResult =
  | { ok: true }
  | { ok: false; reason: 'staff_not_found' | 'forbidden' }
  | { ok: false; reason: 'weak_pin'; problems: PinProblem[] };

export type RemoveStaffResult =
  { ok: true } | { ok: false; reason: 'staff_not_found' | 'last_owner' | 'forbidden' };

export interface StaffAdminService {
  list(venueId: string): Promise<StaffMemberRecord[]>;
  switchable(venueId: string): Promise<SwitchablePerson[]>;
  update(input: UpdateStaffInput): Promise<UpdateStaffResult>;
  setPin(input: SetStaffPinInput): Promise<SetStaffPinResult>;
  remove(input: RemoveStaffInput): Promise<RemoveStaffResult>;
}

/**
 * True when the change takes the member out of the active owners and no other active
 * owner is left. activeOwnerIds is locked by the caller, so the count cannot shift.
 */
function removesLastOwner(
  member: StaffMemberRecord,
  activeOwnerIds: ReadonlyArray<string>,
  after: { roleKey: string; isActive: boolean },
): boolean {
  const isActiveOwner = member.isActive && member.roleKey === ROLE_OWNER;
  const staysActiveOwner = after.isActive && after.roleKey === ROLE_OWNER;
  return isActiveOwner && !staysActiveOwner && activeOwnerIds.length <= 1;
}

/** Only an owner may change, reset the PIN of, or remove a member who holds the owner role. */
function canManageMember(actorRoleKey: string, memberRoleKey: string): boolean {
  return actorRoleKey === ROLE_OWNER || memberRoleKey !== ROLE_OWNER;
}

/** The owner role is set by the developer, never through the API. */
function canAssignRole(roleKey: string, currentRoleKey: string): boolean {
  return roleKey !== ROLE_OWNER || currentRoleKey === ROLE_OWNER;
}

/** A caller may not change their own role or activity. */
function changesOwnAccess(input: UpdateStaffInput): boolean {
  const touchesAccess = input.roleId !== undefined || input.isActive !== undefined;
  return touchesAccess && input.actorStaffId === input.staffId;
}

function changedFieldsOf(input: UpdateStaffInput): string[] {
  const fields: string[] = [];
  if (input.roleId !== undefined) fields.push('role_id');
  if (input.isActive !== undefined) fields.push('is_active');
  return fields;
}

/** Staff admin: list, change, set a PIN for, and remove people of one venue. */
export function createStaffAdminService(deps: StaffAdminServiceDeps): StaffAdminService {
  const { pool, audit } = deps;
  const now = deps.now ?? ((): Date => new Date());

  /** Ends every panel session and refresh token of the staff member. */
  async function endAccess(db: Db, staffId: string, at: Date): Promise<void> {
    await revokeSessionsOfStaff(db, staffId, at);
    await revokeRefreshTokensOfStaff(db, staffId, at);
  }

  async function applyUpdate(
    conn: Db,
    input: UpdateStaffInput,
    at: Date,
  ): Promise<UpdateStaffResult> {
    const activeOwnerIds = await lockActiveOwnerIds(conn, input.venueId);
    const member = await lockStaffOfVenue(conn, input.venueId, input.staffId, at);
    if (!member) return { ok: false, reason: 'staff_not_found' };
    if (!canManageMember(input.actorRoleKey, member.roleKey)) {
      return { ok: false, reason: 'forbidden' };
    }

    const role =
      input.roleId === undefined
        ? { id: member.roleId, key: member.roleKey, name: member.roleName }
        : await findRoleOfVenue(conn, input.venueId, input.roleId);
    if (!role) return { ok: false, reason: 'role_not_found' };
    if (!canAssignRole(role.key, member.roleKey)) return { ok: false, reason: 'forbidden' };

    const isActive = input.isActive ?? member.isActive;
    if (removesLastOwner(member, activeOwnerIds, { roleKey: role.key, isActive })) {
      return { ok: false, reason: 'last_owner' };
    }
    if (changesOwnAccess(input)) return { ok: false, reason: 'forbidden' };

    const roleChanged = role.id !== member.roleId;
    await updateStaffMember(conn, member.id, role.id, isActive);
    if (!isActive || roleChanged) await endAccess(conn, member.id, at);
    await audit.record(
      {
        type: 'staff.updated',
        staffId: member.id,
        venueId: input.venueId,
        updatedBy: input.actorStaffId,
        changedFields: changedFieldsOf(input),
      },
      conn,
    );
    return {
      ok: true,
      staff: { ...member, roleId: role.id, roleKey: role.key, roleName: role.name, isActive },
    };
  }

  async function applySetPin(
    conn: Db,
    input: SetStaffPinInput,
    pinHash: Buffer,
    at: Date,
  ): Promise<SetStaffPinResult> {
    const member = await lockStaffOfVenue(conn, input.venueId, input.staffId, at);
    if (!member) return { ok: false, reason: 'staff_not_found' };
    if (!canManageMember(input.actorRoleKey, member.roleKey)) {
      return { ok: false, reason: 'forbidden' };
    }

    await setStaffPinHash(conn, member.id, pinHash, at, input.actorStaffId);
    await audit.record(
      {
        type: 'staff.pin_set',
        staffId: member.id,
        venueId: input.venueId,
        setBy: input.actorStaffId,
      },
      conn,
    );
    return { ok: true };
  }

  async function applyRemove(
    conn: Db,
    input: RemoveStaffInput,
    at: Date,
  ): Promise<RemoveStaffResult> {
    const activeOwnerIds = await lockActiveOwnerIds(conn, input.venueId);
    const member = await lockStaffOfVenue(conn, input.venueId, input.staffId, at);
    if (!member) return { ok: false, reason: 'staff_not_found' };
    if (!canManageMember(input.actorRoleKey, member.roleKey)) {
      return { ok: false, reason: 'forbidden' };
    }
    if (removesLastOwner(member, activeOwnerIds, { roleKey: member.roleKey, isActive: false })) {
      return { ok: false, reason: 'last_owner' };
    }
    if (member.id === input.actorStaffId) return { ok: false, reason: 'forbidden' };

    await softDeleteStaffMember(conn, member.id, at);
    await endAccess(conn, member.id, at);
    await unlinkRememberedDevices(conn, member.id);
    await audit.record(
      {
        type: 'staff.removed',
        staffId: member.id,
        venueId: input.venueId,
        removedBy: input.actorStaffId,
      },
      conn,
    );
    return { ok: true };
  }

  return {
    list(venueId) {
      return listStaffOfVenue(pool, venueId, now());
    },

    switchable(venueId) {
      return listSwitchablePeople(pool, venueId);
    },

    async update(input) {
      const at = now();
      return withTransaction(pool, (conn) => applyUpdate(conn, input, at));
    },

    async setPin(input) {
      const problems = checkNewPin(input.pin, false);
      if (problems.length > 0) return { ok: false, reason: 'weak_pin', problems };

      const at = now();
      const pinHash = Buffer.from(await argon2.hash(input.pin), 'utf8');
      return withTransaction(pool, (conn) => applySetPin(conn, input, pinHash, at));
    },

    async remove(input) {
      const at = now();
      return withTransaction(pool, (conn) => applyRemove(conn, input, at));
    },
  };
}
