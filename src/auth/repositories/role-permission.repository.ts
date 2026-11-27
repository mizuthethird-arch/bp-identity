import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

interface PermissionRow extends RowDataPacket {
  permission_key: string;
}

/** Returns the permission keys granted to a role id, sorted by permission key. */
export async function findPermissionsByRoleId(pool: DbPool, roleId: string): Promise<string[]> {
  const [rows] = await pool.query<PermissionRow[]>(
    `SELECT permission_key
       FROM role_permissions
      WHERE role_id = ?
      ORDER BY permission_key`,
    [roleId],
  );

  return rows.map((row) => row.permission_key);
}

/** Returns the permission keys granted to the role with the given key, sorted by permission key. */
export async function findPermissionsByRoleKey(pool: DbPool, roleKey: string): Promise<string[]> {
  const [rows] = await pool.query<PermissionRow[]>(
    `SELECT rp.permission_key
       FROM role_permissions rp
       JOIN roles r ON r.id = rp.role_id
      WHERE r.\`key\` = ?
      ORDER BY rp.permission_key`,
    [roleKey],
  );

  return rows.map((row) => row.permission_key);
}

/** Removes one permission from a role. Returns true when a grant was actually removed. */
export async function removePermissionFromRole(
  pool: DbPool,
  roleId: string,
  permission: string,
): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `DELETE FROM role_permissions
      WHERE role_id = ? AND permission_key = ?`,
    [roleId, permission],
  );

  return result.affectedRows === 1;
}
