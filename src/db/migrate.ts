import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DbPool } from './pool.js';

const MIGRATIONS_DIR = join(fileURLToPath(import.meta.url), '..', 'migrations');

/**
 * Applies every *.sql file in src/db/migrations/ in lexical order.
 * Idempotent: uses CREATE TABLE IF NOT EXISTS throughout, so re-running is safe.
 * NILA reviews and approves each migration file before it runs outside tests.
 */
export async function runMigrations(pool: DbPool): Promise<void> {
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();

  for (const file of files) {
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
  }
}
