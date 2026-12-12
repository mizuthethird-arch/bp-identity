import type { RowDataPacket } from 'mysql2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ensureDefaultVenue, ROLE_IDS, seedFirstVenue } from '../../src/db/seed/reference-data.js';
import { migrateDown, runMigrations } from '../helpers/migrate.js';

/** Migration 0016: the default Cocina role loses payments.collect; the other default roles keep it. */

const env = parseEnv(process.env);
const PERMISSION = 'payments.collect';
let pool: DbPool;

async function holders(): Promise<string[]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT role_id FROM role_permissions WHERE permission_key = ? AND role_id IN (?, ?, ?)',
    [PERMISSION, ROLE_IDS.owner, ROLE_IDS.floor, ROLE_IDS.kitchen],
  );
  return rows.map((row) => String(row['role_id'])).sort();
}

async function giveCocinaPaymentsCollect(): Promise<void> {
  await pool.query('INSERT IGNORE INTO role_permissions (role_id, permission_key) VALUES (?, ?)', [
    ROLE_IDS.kitchen,
    PERMISSION,
  ]);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await ensureDefaultVenue(pool);
  await seedFirstVenue(pool);
});

afterAll(async () => {
  await runMigrations(pool);
  await pool.end();
});

describe('migration 0016 cocina without payments.collect', () => {
  it('removes payments.collect from Cocina and keeps it for Sala y barra and Encargado', async () => {
    await migrateDown(pool, 1);
    await giveCocinaPaymentsCollect();
    expect(await holders()).toContain(ROLE_IDS.kitchen);

    await runMigrations(pool);

    expect(await holders()).toEqual([ROLE_IDS.owner, ROLE_IDS.floor].sort());
  });

  it('is safe to run again when Cocina already lost it', async () => {
    await runMigrations(pool);
    expect(await holders()).toEqual([ROLE_IDS.owner, ROLE_IDS.floor].sort());
  });

  it('puts payments.collect back for Cocina when migrating down', async () => {
    await runMigrations(pool);
    await migrateDown(pool, 1);
    expect(await holders()).toEqual([ROLE_IDS.owner, ROLE_IDS.floor, ROLE_IDS.kitchen].sort());
  });
});
