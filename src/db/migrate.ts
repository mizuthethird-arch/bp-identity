import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { RowDataPacket } from 'mysql2';
import type { DbPool } from './pool.js';

const MIGRATIONS_DIR = join(fileURLToPath(import.meta.url), '..', 'migrations');

interface LedgerRow extends RowDataPacket {
  name: string;
  checksum: string | null;
}

interface ColumnRow extends RowDataPacket {
  name: string;
}

export interface MigrationStatus {
  name: string;
  state: 'applied' | 'pending' | 'changed';
}

/** An applied migration file no longer matches the checksum recorded when it ran. */
export class MigrationChangedError extends Error {
  readonly file: string;

  constructor(file: string) {
    super(
      `applied migration ${file} has changed since it ran; restore the file or add a new migration`,
    );
    this.name = 'MigrationChangedError';
    this.file = file;
  }
}

/** A migration cannot be reverted because its down script is not in down/. */
export class MissingDownError extends Error {
  readonly file: string;

  constructor(file: string) {
    super(`migration ${file} has no down script in down/`);
    this.name = 'MissingDownError';
    this.file = file;
  }
}

function checksumOf(raw: Buffer): string {
  return createHash('sha256').update(raw).digest('hex');
}

/** Splits a migration file into statements, ignoring full-line comments. */
function statementsOf(raw: string): string[] {
  // Remove full-line comments first so a ';' inside a comment never splits a statement.
  const code = raw
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
  return code
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function downFileOf(file: string): string {
  return file.replace(/\.sql$/, '.down.sql');
}

async function migrationFiles(dir: string): Promise<string[]> {
  return (await readdir(dir)).filter((f) => f.endsWith('.sql')).sort();
}

/** Creates the ledger if needed and adds the checksum column to a ledger made before it. */
async function ensureLedger(pool: DbPool): Promise<void> {
  await pool.query(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
       name       VARCHAR(190) NOT NULL,
       applied_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
       checksum   CHAR(64)     NULL,
       PRIMARY KEY (name)
     ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  );
  const [columns] = await pool.query<ColumnRow[]>(
    `SELECT COLUMN_NAME AS name FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'schema_migrations' AND COLUMN_NAME = 'checksum'`,
  );
  if (columns.length === 0) {
    await pool.query('ALTER TABLE schema_migrations ADD COLUMN checksum CHAR(64) NULL');
  }
}

/** The applied files in name order, each with its recorded checksum (null before it was recorded). */
async function readLedger(pool: DbPool): Promise<Map<string, string | null>> {
  const [rows] = await pool.query<LedgerRow[]>(
    'SELECT name, checksum FROM schema_migrations ORDER BY name',
  );
  return new Map(rows.map((row) => [row.name, row.checksum]));
}

/**
 * Applies every *.sql file in dir in lexical order, once. Each applied file is recorded
 * with its SHA-256 and skipped afterwards, so a file may use statements that are not
 * re-runnable, such as ALTER TABLE ... ADD COLUMN. Refuses to run when an applied file
 * no longer matches its recorded checksum. Returns the names applied by this call.
 * NILA reviews and approves each migration file before it runs outside tests.
 */
export async function runMigrations(pool: DbPool, dir = MIGRATIONS_DIR): Promise<string[]> {
  await ensureLedger(pool);
  const applied = await readLedger(pool);
  const newlyApplied: string[] = [];

  for (const file of await migrationFiles(dir)) {
    const raw = await readFile(join(dir, file));
    const checksum = checksumOf(raw);

    if (applied.has(file)) {
      const recorded = applied.get(file);
      if (recorded === null || recorded === undefined) {
        // Applied before checksums existed: record the current checksum once.
        await pool.query('UPDATE schema_migrations SET checksum = ? WHERE name = ?', [
          checksum,
          file,
        ]);
      } else if (recorded !== checksum) {
        throw new MigrationChangedError(file);
      }
      continue;
    }

    for (const stmt of statementsOf(raw.toString('utf8'))) {
      await pool.query(stmt);
    }
    await pool.query('INSERT INTO schema_migrations (name, checksum) VALUES (?, ?)', [
      file,
      checksum,
    ]);
    newlyApplied.push(file);
  }
  return newlyApplied;
}

/**
 * Reverts the newest `steps` applied migrations, newest first, each with its down script.
 * Every down script is read before any statement runs, so a missing one changes nothing.
 * Returns the names reverted. DDL is not transactional: a failure partway through leaves the
 * earlier statements applied, and the ledger row for the failed file stays.
 */
export async function migrateDown(
  pool: DbPool,
  steps: number,
  dir = MIGRATIONS_DIR,
): Promise<string[]> {
  await ensureLedger(pool);
  const targets = [...(await readLedger(pool)).keys()].reverse().slice(0, steps);

  const plan: { file: string; statements: string[] }[] = [];
  for (const file of targets) {
    let raw: string;
    try {
      raw = await readFile(join(dir, 'down', downFileOf(file)), 'utf8');
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
        throw new MissingDownError(file);
      }
      throw error;
    }
    plan.push({ file, statements: statementsOf(raw) });
  }

  for (const { file, statements } of plan) {
    for (const stmt of statements) {
      await pool.query(stmt);
    }
    await pool.query('DELETE FROM schema_migrations WHERE name = ?', [file]);
  }
  return targets;
}

/** Each migration file with its state: applied, pending, or changed since it ran. */
export async function migrateStatus(
  pool: DbPool,
  dir = MIGRATIONS_DIR,
): Promise<MigrationStatus[]> {
  await ensureLedger(pool);
  const applied = await readLedger(pool);
  const statuses: MigrationStatus[] = [];

  for (const file of await migrationFiles(dir)) {
    if (!applied.has(file)) {
      statuses.push({ name: file, state: 'pending' });
      continue;
    }
    const recorded = applied.get(file);
    const checksum = checksumOf(await readFile(join(dir, file)));
    const unchanged = recorded === null || recorded === checksum;
    statuses.push({ name: file, state: unchanged ? 'applied' : 'changed' });
  }
  return statuses;
}
