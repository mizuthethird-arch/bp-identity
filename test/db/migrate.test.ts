import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  MigrationChangedError,
  MissingDownError,
  migrateDown,
  migrateStatus,
  runMigrations,
} from '../../src/db/migrate.js';
import {
  emptyLedger,
  fakeMigrationPool,
  type FakeLedger,
  type LedgerRow,
} from '../helpers/fake-migration-pool.js';

// The runner applies each migration once and records a SHA-256 of its file. It refuses to run
// when an applied file has changed, reverts the newest migrations from their down scripts, and
// reports which files are applied, pending or changed.

const MIGRATIONS = join(import.meta.dirname, '..', '..', 'src', 'db', 'migrations');
const FIXTURES = join(import.meta.dirname, 'fixtures');
const WRONG = '0'.repeat(64);

async function upFiles(): Promise<string[]> {
  return (await readdir(MIGRATIONS)).filter((f) => f.endsWith('.sql')).sort();
}

async function checksumOf(file: string, dir = MIGRATIONS): Promise<string> {
  const raw = await readFile(join(dir, file));
  return createHash('sha256').update(raw).digest('hex');
}

/** A ledger where every current migration is applied with its real checksum. */
async function fullLedger(): Promise<FakeLedger> {
  const rows: LedgerRow[] = [];
  for (const file of await upFiles()) {
    rows.push({ name: file, checksum: await checksumOf(file) });
  }
  return { rows, hasChecksumColumn: true };
}

describe('runMigrations (up)', () => {
  it('applies every file the first time and records each one with its checksum', async () => {
    const { pool, statements, ledger } = fakeMigrationPool();
    await runMigrations(pool);

    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_roles'))).toBe(
      true,
    );
    const files = await upFiles();
    expect(ledger.rows.map((r) => r.name)).toEqual(files);
    expect(ledger.rows[0]?.checksum).toBe(await checksumOf(files[0] ?? ''));
  });

  it('skips files already recorded with a matching checksum', async () => {
    const { pool, statements } = fakeMigrationPool(await fullLedger());
    await runMigrations(pool);

    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_roles'))).toBe(
      false,
    );
    expect(statements.some((s) => s.startsWith('INSERT INTO schema_migrations'))).toBe(false);
  });

  it('adds the checksum column to a ledger created before checksums existed', async () => {
    const { pool, statements, ledger } = fakeMigrationPool({ rows: [], hasChecksumColumn: false });
    await runMigrations(pool);

    expect(statements).toContain('ALTER TABLE schema_migrations ADD COLUMN checksum CHAR(64) NULL');
    expect(ledger.hasChecksumColumn).toBe(true);
  });

  it('fills in the checksum of applied files that have none yet, without re-running them', async () => {
    const ledger = await fullLedger();
    for (const row of ledger.rows) row.checksum = null;
    const { pool, statements } = fakeMigrationPool(ledger);
    await runMigrations(pool);

    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_roles'))).toBe(
      false,
    );
    expect(
      statements.filter((s) => s.startsWith('UPDATE schema_migrations SET checksum')),
    ).toHaveLength(ledger.rows.length);
    expect(ledger.rows.every((r) => r.checksum !== null)).toBe(true);
  });

  it('refuses to run when an applied file has changed, and runs nothing', async () => {
    const ledger = await fullLedger();
    const first = ledger.rows[0];
    if (first) first.checksum = WRONG;
    const { pool, statements } = fakeMigrationPool(ledger);

    await expect(runMigrations(pool)).rejects.toThrow(MigrationChangedError);
    await expect(runMigrations(pool)).rejects.toThrow(/0001_identity_schema\.sql/);
    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_'))).toBe(false);
    expect(statements.some((s) => s.startsWith('INSERT INTO schema_migrations'))).toBe(false);
  });
});

describe('migrateDown', () => {
  it('reverts the newest migrations, newest first, and removes their rows', async () => {
    const { pool, statements, ledger } = fakeMigrationPool(await fullLedger());
    await migrateDown(pool, 2);

    const drops = statements.filter((s) => s.startsWith('DROP TABLE'));
    expect(drops[0]).toContain('ops_audit_log');
    expect(drops[1]).toContain('ordering_orders');
    expect(drops).toHaveLength(2);
    const files = await upFiles();
    expect(ledger.rows.map((r) => r.name)).toEqual(files.slice(0, -2));
  });

  it('reverts everything applied when asked for more steps than exist', async () => {
    const { pool, ledger } = fakeMigrationPool(await fullLedger());
    await migrateDown(pool, 100);
    expect(ledger.rows).toEqual([]);
  });

  it('does nothing when nothing is applied', async () => {
    const { pool, statements } = fakeMigrationPool(emptyLedger());
    await migrateDown(pool, 1);
    expect(statements.some((s) => s.startsWith('DROP'))).toBe(false);
  });

  it('refuses before running anything when a down script is missing', async () => {
    const ledger: FakeLedger = {
      rows: [{ name: '0001_thing.sql', checksum: WRONG }],
      hasChecksumColumn: true,
    };
    const { pool, statements } = fakeMigrationPool(ledger);

    await expect(migrateDown(pool, 1, join(FIXTURES, 'no-down'))).rejects.toThrow(MissingDownError);
    expect(statements.some((s) => s.startsWith('DROP'))).toBe(false);
    expect(ledger.rows).toHaveLength(1);
  });

  it('rethrows a read error other than a missing down script', async () => {
    const ledger: FakeLedger = {
      rows: [{ name: '0001_thing.sql', checksum: WRONG }],
      hasChecksumColumn: true,
    };
    const { pool } = fakeMigrationPool(ledger);

    await expect(migrateDown(pool, 1, join(FIXTURES, 'down-unreadable'))).rejects.toThrow(/EISDIR/);
  });
});

describe('migrateStatus', () => {
  it('reports each file as applied, pending or changed', async () => {
    const ledger = await fullLedger();
    ledger.rows = ledger.rows.slice(0, 3);
    const changed = ledger.rows[1];
    if (changed) changed.checksum = WRONG;
    const { pool } = fakeMigrationPool(ledger);

    const status = await migrateStatus(pool);
    const files = await upFiles();
    expect(status.slice(0, 3).map((s) => s.state)).toEqual(['applied', 'changed', 'applied']);
    expect(status.slice(3).every((s) => s.state === 'pending')).toBe(true);
    expect(status.map((s) => s.name)).toEqual(files);
  });
});
