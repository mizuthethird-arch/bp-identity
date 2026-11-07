import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

interface PermissionRow extends RowDataPacket {
  permission: string;
}

/** Returns the permission keys granted to a role id, sorted by permission key. */
export async function findPermissionsByRoleId(pool: DbPool, roleId: string): Promise<string[]> {
  const [rows] = await pool.query<PermissionRow[]>(
    `SELECT permission
       FROM identity_role_permissions
      WHERE role_id = ?
      ORDER BY permission`,
    [roleId],
  );

  return rows.map((row) => row.permission);
}

/** Returns the permission keys granted to the role with the given name, sorted by permission key. */
export async function findPermissionsByRoleName(pool: DbPool, roleName: string): Promise<string[]> {
  const [rows] = await pool.query<PermissionRow[]>(
    `SELECT rp.permission
       FROM identity_role_permissions rp
       JOIN identity_roles r ON r.id = rp.role_id
      WHERE r.name = ?
      ORDER BY rp.permission`,
    [roleName],
  );

  return rows.map((row) => row.permission);
}

/** Removes one permission from a role. Returns true when a grant was actually removed. */
export async function removePermissionFromRole(
  pool: DbPool,
  roleId: string,
  permission: string,
): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `DELETE FROM identity_role_permissions
      WHERE role_id = ? AND permission = ?`,
    [roleId, permission],
  );

  return result.affectedRows === 1;
}
