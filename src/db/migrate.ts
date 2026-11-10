import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { RowDataPacket } from 'mysql2';
import type { DbPool } from './pool.js';

const MIGRATIONS_DIR = join(fileURLToPath(import.meta.url), '..', 'migrations');

interface AppliedRow extends RowDataPacket {
  name: string;
}

/**
 * Applies every *.sql file in src/db/migrations/ in lexical order, once. Each applied
 * file is recorded in schema_migrations and skipped afterwards, so a file may use
 * statements that are not re-runnable, such as ALTER TABLE ... ADD COLUMN.
 * NILA reviews and approves each migration file before it runs outside tests.
 */
export async function runMigrations(pool: DbPool): Promise<void> {
  await pool.query(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
       name       VARCHAR(190) NOT NULL,
       applied_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
       PRIMARY KEY (name)
     ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  );
  const [appliedRows] = await pool.query<AppliedRow[]>('SELECT name FROM schema_migrations');
  const applied = new Set(appliedRows.map((row) => row.name));

  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();

  for (const file of files) {
    if (applied.has(file)) continue;
    const raw = await readFile(join(MIGRATIONS_DIR, file), 'utf8');
    // Remove full-line comments first so a ';' inside a comment never splits a statement.
    const code = raw
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');
    const statements = code
      .split(';')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    for (const stmt of statements) {
      await pool.query(stmt);
    }
    await pool.query('INSERT INTO schema_migrations (name) VALUES (?)', [file]);
  }
}
