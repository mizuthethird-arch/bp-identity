import type { RowDataPacket } from 'mysql2';
import { afterAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { runMigrations, migrateDown } from '../../src/db/migrate.js';
import { createPool, type DbPool } from '../../src/db/pool.js';

// Up, down to nothing, up again: the schema after the second up must match the first, table
// for table, column for column. Runs against a real MySQL. The ledger table is left out of the
// dump because the runner owns it.

const env = parseEnv(process.env);
const pool: DbPool = createPool(env);

interface TableRow extends RowDataPacket {
  name: string;
}

interface CreateRow extends RowDataPacket {
  'Create Table': string;
}

async function dumpSchema(db: DbPool): Promise<Record<string, string>> {
  const [tables] = await db.query<TableRow[]>(
    `SELECT TABLE_NAME AS name FROM information_schema.TABLES
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME <> 'schema_migrations'
     ORDER BY TABLE_NAME`,
  );
  const dump: Record<string, string> = {};
  for (const { name } of tables) {
    const [rows] = await db.query<CreateRow[]>(`SHOW CREATE TABLE \`${name}\``);
    dump[name] = rows[0]?.['Create Table'] ?? '';
  }
  return dump;
}

afterAll(async () => {
  await runMigrations(pool);
  await pool.end();
});

describe('migrations round trip', () => {
  it('up, down to nothing, up again leaves an identical schema', async () => {
    await runMigrations(pool);
    const first = await dumpSchema(pool);
    expect(Object.keys(first).length).toBeGreaterThan(0);

    await migrateDown(pool, 100);
    expect(await dumpSchema(pool)).toEqual({});

    await runMigrations(pool);
    expect(await dumpSchema(pool)).toEqual(first);
  });
});
