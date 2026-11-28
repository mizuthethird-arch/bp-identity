import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';

export interface RoleRecord {
  id: string;
  key: string;
  name: string;
  isSystem: boolean;
}

export interface RoleGrantRecord {
  roleId: string;
  permissionKey: string;
}

export interface PermissionRecord {
  key: string;
  label: string;
  group: string;
  ownerLocked: boolean;
}

interface RoleRow extends RowDataPacket {
  id: string;
  key: string;
  name: string;
  is_system: number;
}

interface GrantRow extends RowDataPacket {
  role_id: string;
  permission_key: string;
}

interface PermissionRow extends RowDataPacket {
  key: string;
  label: string;
  grp: string;
  owner_locked: number;
}

interface KeyRow extends RowDataPacket {
  key: string;
}

function toRoleRecord(row: RoleRow): RoleRecord {
  return { id: row.id, key: row.key, name: row.name, isSystem: row.is_system === 1 };
}

export async function listRolesOfVenue(pool: DbPool, venueId: string): Promise<RoleRecord[]> {
  const [rows] = await pool.query<RoleRow[]>(
    `SELECT id, \`key\`, name, is_system
       FROM roles
      WHERE venue_id = ?
      ORDER BY \`key\``,
    [venueId],
  );
  return rows.map(toRoleRecord);
}

/** Every grant of every role of one venue, by permission key within each role. */
export async function listGrantsOfVenue(pool: DbPool, venueId: string): Promise<RoleGrantRecord[]> {
  const [rows] = await pool.query<GrantRow[]>(
    `SELECT rp.role_id, rp.permission_key
       FROM role_permissions rp
       JOIN roles r ON r.id = rp.role_id
      WHERE r.venue_id = ?
      ORDER BY rp.permission_key`,
    [venueId],
  );
  return rows.map((row) => ({ roleId: row.role_id, permissionKey: row.permission_key }));
}

export async function listPermissionCatalog(pool: DbPool): Promise<PermissionRecord[]> {
  const [rows] = await pool.query<PermissionRow[]>(
    `SELECT \`key\`, label, grp, owner_locked
       FROM permissions
      ORDER BY \`key\``,
  );
  return rows.map((row) => ({
    key: row.key,
    label: row.label,
    group: row.grp,
    ownerLocked: row.owner_locked === 1,
  }));
}

/** Finds a role of one venue. Pass `forUpdate` inside a transaction to lock the row. */
export async function findRoleOfVenue(
  db: Db,
  venueId: string,
  roleId: string,
  forUpdate = false,
): Promise<RoleRecord | null> {
  const [rows] = await db.query<RoleRow[]>(
    `SELECT id, \`key\`, name, is_system
       FROM roles
      WHERE id = ? AND venue_id = ?
      LIMIT 1${forUpdate ? ' FOR UPDATE' : ''}`,
    [roleId, venueId],
  );
  const row = rows[0];
  return row ? toRoleRecord(row) : null;
}

export async function findCatalogPermissionKeys(db: Db): Promise<string[]> {
  const [rows] = await db.query<KeyRow[]>('SELECT `key` FROM permissions');
  return rows.map((row) => row.key);
}

export async function deleteGrantsOfRole(db: Db, roleId: string): Promise<void> {
  await db.execute('DELETE FROM role_permissions WHERE role_id = ?', [roleId]);
}

/** Inserts one grant per key, each stamped with who granted it. Does nothing for an empty list. */
export async function insertGrants(
  db: Db,
  roleId: string,
  permissionKeys: ReadonlyArray<string>,
  grantedBy: string,
): Promise<void> {
  if (permissionKeys.length === 0) return;

  const placeholders = permissionKeys.map(() => '(?, ?, ?)').join(', ');
  const params = permissionKeys.flatMap((key) => [roleId, key, grantedBy]);
  await db.execute(
    `INSERT INTO role_permissions (role_id, permission_key, granted_by) VALUES ${placeholders}`,
    params,
  );
}
