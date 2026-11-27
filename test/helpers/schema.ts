import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../src/db/pool.js';

interface NameRow extends RowDataPacket {
  name: string;
}

/** Column names of a table or view in the current database, in table order. */
export async function columnsOf(pool: DbPool, table: string): Promise<string[]> {
  const [rows] = await pool.query<NameRow[]>(
    `SELECT COLUMN_NAME AS name
       FROM information_schema.COLUMNS
      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?
      ORDER BY ORDINAL_POSITION`,
    [table],
  );
  return rows.map((row) => row.name);
}

/** True when a base table with this name exists in the current database. */
export async function tableExists(pool: DbPool, table: string): Promise<boolean> {
  const [rows] = await pool.query<NameRow[]>(
    `SELECT TABLE_NAME AS name
       FROM information_schema.TABLES
      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'`,
    [table],
  );
  return rows.length > 0;
}

/** True when a view with this name exists in the current database. */
export async function viewExists(pool: DbPool, view: string): Promise<boolean> {
  const [rows] = await pool.query<NameRow[]>(
    `SELECT TABLE_NAME AS name
       FROM information_schema.VIEWS
      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`,
    [view],
  );
  return rows.length > 0;
}
