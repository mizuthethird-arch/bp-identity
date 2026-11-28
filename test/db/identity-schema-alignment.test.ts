import { randomBytes, randomUUID } from 'node:crypto';
import type { RowDataPacket } from 'mysql2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { columnsOf, tableExists, viewExists } from '../helpers/schema.js';

const env = parseEnv(process.env);
let pool: DbPool;

interface KeyUsageRow extends RowDataPacket {
  constraint_name: string;
  column_name: string;
  referenced_table: string | null;
  referenced_column: string | null;
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
});

afterAll(async () => {
  await pool.end();
});

describe('identity schema alignment', () => {
  it('renames staff_pins.failed_attempts to failed_count and adds set_at and set_by', async () => {
    const columns = await columnsOf(pool, 'staff_pins');
    expect(columns).toEqual(expect.arrayContaining(['failed_count', 'set_at', 'set_by']));
    expect(columns).not.toContain('failed_attempts');
  });

  it('adds device_id and created_at to refresh_tokens', async () => {
    const columns = await columnsOf(pool, 'refresh_tokens');
    expect(columns).toEqual(expect.arrayContaining(['device_id', 'created_at']));
  });

  it('adds venue_id, device_id, method and success to auth_attempts and renames subject_key', async () => {
    const columns = await columnsOf(pool, 'auth_attempts');
    expect(columns).toEqual(
      expect.arrayContaining(['venue_id', 'device_id', 'method', 'subject_hash', 'success']),
    );
    expect(columns).not.toContain('subject_key');
  });

  it('adds granted_at and granted_by to role_permissions and renames permission to permission_key', async () => {
    const columns = await columnsOf(pool, 'role_permissions');
    expect(columns).toEqual(expect.arrayContaining(['granted_at', 'granted_by', 'permission_key']));
    expect(columns).not.toContain('permission');
  });

  it('keeps permission_key in the primary key and as a foreign key to permissions.key', async () => {
    const [rows] = await pool.query<KeyUsageRow[]>(
      `SELECT CONSTRAINT_NAME AS constraint_name, COLUMN_NAME AS column_name,
              REFERENCED_TABLE_NAME AS referenced_table,
              REFERENCED_COLUMN_NAME AS referenced_column
         FROM information_schema.KEY_COLUMN_USAGE
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'role_permissions'
        ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION`,
    );

    const primaryKey = rows
      .filter((row) => row.constraint_name === 'PRIMARY')
      .map((row) => row.column_name);
    expect(primaryKey).toEqual(['role_id', 'permission_key']);
    expect(rows).toContainEqual(
      expect.objectContaining({
        column_name: 'permission_key',
        referenced_table: 'permissions',
        referenced_column: 'key',
      }),
    );
  });

  it('moves the remembered-device token state onto devices', async () => {
    const columns = await columnsOf(pool, 'devices');
    expect(columns).toEqual(
      expect.arrayContaining([
        'expires_at',
        'paired_by',
        'pin_failed_count',
        'pin_locked_until',
        'prev_token_hash',
        'prev_valid_until',
        'remember_expires_at',
        'remembered_staff_id',
      ]),
    );
  });

  it('drops the device_tokens table', async () => {
    expect(await tableExists(pool, 'device_tokens')).toBe(false);
  });

  it('creates magic_links_with_codes as a view over magic_links', async () => {
    expect(await viewExists(pool, 'magic_links_with_codes')).toBe(true);

    const linkColumns = await columnsOf(pool, 'magic_links');
    const viewColumns = await columnsOf(pool, 'magic_links_with_codes');
    expect(viewColumns).toEqual(
      expect.arrayContaining([...linkColumns, 'code_hash', 'code_attempts']),
    );
  });

  it('keeps a magic link without a code row in the view (left join)', async () => {
    const userId = randomUUID();
    const withCode = randomUUID();
    const withoutCode = randomUUID();
    const email = `${userId}@example.test`;
    await pool.query(`INSERT INTO users (id, email, display_name) VALUES (?, ?, 'View Test')`, [
      userId,
      email,
    ]);
    for (const id of [withCode, withoutCode]) {
      await pool.query(
        `INSERT INTO magic_links (id, user_id, token_hash, expires_at)
         VALUES (?, ?, ?, NOW(3) + INTERVAL 1 HOUR)`,
        [id, userId, randomBytes(32)],
      );
    }
    await pool.query(
      `INSERT INTO magic_link_codes (magic_link_id, code_hash)
       VALUES (?, ?)`,
      [withCode, Buffer.alloc(32, 5)],
    );

    try {
      const [rows] = await pool.query<RowDataPacket[]>(
        'SELECT id, code_hash FROM magic_links_with_codes WHERE user_id = ?',
        [userId],
      );
      expect(rows).toHaveLength(2);
      const byId = new Map(rows.map((row) => [row['id'] as string, row['code_hash']]));
      expect(byId.get(withCode)).toEqual(Buffer.alloc(32, 5));
      expect(byId.get(withoutCode)).toBeNull();
    } finally {
      await pool.query('DELETE FROM magic_link_codes WHERE magic_link_id IN (?, ?)', [
        withCode,
        withoutCode,
      ]);
      await pool.query('DELETE FROM magic_links WHERE user_id = ?', [userId]);
      await pool.query('DELETE FROM users WHERE id = ?', [userId]);
    }
  });
});
