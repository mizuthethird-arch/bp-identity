import { describe, expect, it } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { runMigrations } from '../../src/db/migrate.js';

const MIGRATIONS = join(import.meta.dirname, '..', '..', 'src', 'db', 'migrations');

// The runner applies each migration file once, records it, and skips it afterwards.
// A fake pool records every statement and answers the bookkeeping query.

function fakePool(applied: string[]): { pool: DbPool; statements: string[] } {
  const statements: string[] = [];
  const pool = {
    query: (sql: string, params?: unknown[]): Promise<unknown> => {
      statements.push(params ? `${sql} ${JSON.stringify(params)}` : sql);
      if (sql.startsWith('SELECT name FROM schema_migrations')) {
        return Promise.resolve([applied.map((name) => ({ name })), []]);
      }
      return Promise.resolve([[], []]);
    },
  } as unknown as DbPool;
  return { pool, statements };
}

describe('runMigrations', () => {
  it('runs every file the first time and records each one', async () => {
    const { pool, statements } = fakePool([]);
    await runMigrations(pool);

    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_roles'))).toBe(
      true,
    );
    const recorded = statements.filter((s) => s.startsWith('INSERT INTO schema_migrations'));
    const files = (await readdir(MIGRATIONS)).filter((f) => f.endsWith('.sql'));
    expect(recorded.length).toBe(files.length);
  });

  it('skips files already recorded, so a non-idempotent ALTER never runs twice', async () => {
    const existing = (await readdir(MIGRATIONS)).filter((f) => f.endsWith('.sql'));
    const { pool, statements } = fakePool(existing);
    await runMigrations(pool);

    expect(statements.some((s) => s.includes('CREATE TABLE IF NOT EXISTS identity_roles'))).toBe(
      false,
    );
    expect(statements.filter((s) => s.startsWith('INSERT INTO schema_migrations'))).toHaveLength(0);
  });
});
