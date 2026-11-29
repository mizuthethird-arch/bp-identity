import { randomUUID } from 'node:crypto';
import type { RowDataPacket } from 'mysql2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations, migrateDown } from '../helpers/migrate.js';
import { tableExists } from '../helpers/schema.js';

/** Migration 0013: the oauth_identities constraints the Google sign-in relies on, and a round trip on a real engine. */

const env = parseEnv(process.env);
let pool: DbPool;

interface KeyRow extends RowDataPacket {
  key_name: string;
  column_name: string;
  non_unique: number;
}

interface ExplainRow extends RowDataPacket {
  key: string | null;
  table: string;
}

async function keysOf(): Promise<KeyRow[]> {
  const [rows] = await pool.query<KeyRow[]>(
    `SELECT INDEX_NAME AS key_name, COLUMN_NAME AS column_name, NON_UNIQUE AS non_unique
       FROM information_schema.STATISTICS
      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'oauth_identities'
      ORDER BY INDEX_NAME, SEQ_IN_INDEX`,
  );
  return rows;
}

async function linkUser(): Promise<string> {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, display_name, kind)
     VALUES (?, ?, 'Schema Test', 'customer')`,
    [id, `oauth-schema-${id}@example.com`],
  );
  return id;
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
});

afterAll(async () => {
  await pool.query(`DELETE FROM oauth_identities WHERE subject LIKE 'schema-test-%'`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'oauth-schema-%'`);
  await runMigrations(pool);
  await pool.end();
});

describe('oauth_identities schema', () => {
  it('keys each provider subject once, with the provider and subject as the primary key', async () => {
    const keys = await keysOf();
    const primary = keys.filter((key) => key.key_name === 'PRIMARY').map((key) => key.column_name);

    expect(primary).toEqual(['provider', 'subject']);
  });

  it('indexes user_id for the foreign key and the reverse lookup', async () => {
    const keys = await keysOf();
    const byUser = keys.filter((key) => key.key_name === 'idx_identity_oauth_identities_user');

    expect(byUser.map((key) => key.column_name)).toEqual(['user_id']);
    expect(byUser[0]?.non_unique).toBe(1);
  });

  it('refuses a second link for the same provider subject', async () => {
    const userId = await linkUser();
    const subject = `schema-test-${randomUUID()}`;
    const link = ['google', subject, userId, 'first@example.com', new Date()];
    await pool.query(
      'INSERT INTO oauth_identities (provider, subject, user_id, email, linked_at) VALUES (?, ?, ?, ?, ?)',
      link,
    );

    await expect(
      pool.query(
        'INSERT INTO oauth_identities (provider, subject, user_id, email, linked_at) VALUES (?, ?, ?, ?, ?)',
        ['google', subject, userId, 'second@example.com', new Date()],
      ),
    ).rejects.toMatchObject({ code: 'ER_DUP_ENTRY' });
  });

  it('refuses a link to a user that does not exist', async () => {
    await expect(
      pool.query(
        'INSERT INTO oauth_identities (provider, subject, user_id, email, linked_at) VALUES (?, ?, ?, ?, ?)',
        ['google', `schema-test-${randomUUID()}`, randomUUID(), 'ghost@example.com', new Date()],
      ),
    ).rejects.toMatchObject({ code: 'ER_NO_REFERENCED_ROW_2' });
  });

  it('finds the linked user of a subject through the primary key', async () => {
    const userId = await linkUser();
    const subject = `schema-test-${randomUUID()}`;
    await pool.query(
      'INSERT INTO oauth_identities (provider, subject, user_id, email, linked_at) VALUES (?, ?, ?, ?, ?)',
      ['google', subject, userId, 'plan@example.com', new Date()],
    );

    const [plan] = await pool.query<ExplainRow[]>(
      `EXPLAIN SELECT u.id
         FROM oauth_identities oi
         JOIN users u ON u.id = oi.user_id
        WHERE oi.provider = ? AND oi.subject = ? AND u.deleted_at IS NULL`,
      ['google', subject],
    );

    expect(plan.find((row) => row.table === 'oi')?.key).toBe('PRIMARY');
  });

  it('steps back to the schema before 0013 and forward again', async () => {
    expect(await tableExists(pool, 'oauth_identities')).toBe(true);

    await migrateDown(pool, 3);
    expect(await tableExists(pool, 'oauth_identities')).toBe(false);
    expect(await tableExists(pool, 'device_pairing_codes')).toBe(true);

    await runMigrations(pool);
    expect(await tableExists(pool, 'oauth_identities')).toBe(true);
  });
});
