import { createOutbox } from '@barpraza/service-kit';
import type { PoolConnection } from 'mysql2/promise';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { assertRoleKeepsLockedPermissions, PermissionLockError } from './permissions.js';
import {
  deleteGrantsOfRole,
  findCatalogPermissionKeys,
  findRoleOfVenue,
  insertGrants,
  listGrantsOfVenue,
  listPermissionCatalog,
  listRolesOfVenue,
  type PermissionRecord,
  type RoleRecord,
} from './repositories/role-admin.repository.js';

export interface RoleAdminServiceDeps {
  pool: DbPool;
  audit: AuditLogger;
  /** Drops the cached permissions of a role. Called after the change commits. */
  invalidate: (roleKey: string) => void;
}

export interface RoleSummary {
  id: string;
  key: string;
  name: string;
  isSystem: boolean;
  permissions: string[];
}

export interface RoleListing {
  roles: RoleSummary[];
  permissions: PermissionRecord[];
}

export interface ReplacePermissionsInput {
  venueId: string;
  actorStaffId: string;
  roleId: string;
  permissionKeys: ReadonlyArray<string>;
}

export type ReplacePermissionsResult =
  | { ok: true; role: RoleSummary }
  | { ok: false; reason: 'role_not_found' | 'owner_locked_permission' }
  | { ok: false; reason: 'unknown_permission'; unknownKeys: string[] };

export interface RoleAdminService {
  list(venueId: string): Promise<RoleListing>;
  replacePermissions(input: ReplacePermissionsInput): Promise<ReplacePermissionsResult>;
}

/** False when the role would lose a permission the owner role must keep. */
function keepsLockedPermissions(roleKey: string, permissionKeys: ReadonlyArray<string>): boolean {
  try {
    assertRoleKeepsLockedPermissions(roleKey, permissionKeys);
    return true;
  } catch (error) {
    if (error instanceof PermissionLockError) return false;
    throw error;
  }
}

function sortedUnique(keys: ReadonlyArray<string>): string[] {
  return [...new Set(keys)].sort();
}

/** Role permissions: list the roles of a venue and replace the grants of one role. */
export function createRoleAdminService(deps: RoleAdminServiceDeps): RoleAdminService {
  const { pool, audit } = deps;

  async function applyReplacement(
    conn: PoolConnection,
    input: ReplacePermissionsInput,
    permissionKeys: string[],
  ): Promise<ReplacePermissionsResult> {
    const role = await findRoleOfVenue(conn, input.venueId, input.roleId, true);
    if (!role) return { ok: false, reason: 'role_not_found' };

    const catalog = new Set(await findCatalogPermissionKeys(conn));
    const unknownKeys = permissionKeys.filter((key) => !catalog.has(key));
    if (unknownKeys.length > 0) return { ok: false, reason: 'unknown_permission', unknownKeys };

    if (!keepsLockedPermissions(role.key, permissionKeys)) {
      return { ok: false, reason: 'owner_locked_permission' };
    }

    await deleteGrantsOfRole(conn, role.id);
    await insertGrants(conn, role.id, permissionKeys, input.actorStaffId);
    await audit.record(
      {
        type: 'role.permissions_changed',
        roleId: role.id,
        venueId: input.venueId,
        changedBy: input.actorStaffId,
        permissionKeys,
      },
      conn,
    );
    await createOutbox({ producer: 'identity', venueId: input.venueId }).enqueue(
      conn,
      'permissions.changed',
      { role_id: role.id, permission_keys: permissionKeys.join(',') },
    );
    return { ok: true, role: toSummary(role, permissionKeys) };
  }

  return {
    async list(venueId) {
      const [roles, grants, permissions] = await Promise.all([
        listRolesOfVenue(pool, venueId),
        listGrantsOfVenue(pool, venueId),
        listPermissionCatalog(pool),
      ]);
      return {
        roles: roles.map((role) =>
          toSummary(
            role,
            grants.filter((grant) => grant.roleId === role.id).map((grant) => grant.permissionKey),
          ),
        ),
        permissions,
      };
    },

    async replacePermissions(input) {
      const permissionKeys = sortedUnique(input.permissionKeys);
      const outcome = await withTransaction(pool, (conn) =>
        applyReplacement(conn, input, permissionKeys),
      );
      if (outcome.ok) deps.invalidate(outcome.role.key);
      return outcome;
    },
  };
}

function toSummary(role: RoleRecord, permissions: string[]): RoleSummary {
  return {
    id: role.id,
    key: role.key,
    name: role.name,
    isSystem: role.isSystem,
    permissions,
  };
}
