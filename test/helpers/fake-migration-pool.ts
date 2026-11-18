import type { DbPool } from '../../src/db/pool.js';

// An in-memory stand-in for the schema_migrations ledger. It answers the runner's bookkeeping
// queries and records every statement, so migration tests can check order and effects without
// a database. Tests that need real DDL use the integration suites instead.

export interface LedgerRow {
  name: string;
  checksum: string | null;
}

export interface FakeLedger {
  rows: LedgerRow[];
  hasChecksumColumn: boolean;
}

export interface FakeMigrationPool {
  pool: DbPool;
  statements: string[];
  ledger: FakeLedger;
}

export function emptyLedger(): FakeLedger {
  return { rows: [], hasChecksumColumn: true };
}

export function fakeMigrationPool(ledger: FakeLedger = emptyLedger()): FakeMigrationPool {
  const statements: string[] = [];

  const answer = (sql: string, params: unknown[] = []): Promise<unknown> => {
    statements.push(sql);
    if (sql.includes('information_schema.COLUMNS')) {
      const found = ledger.hasChecksumColumn ? [{ name: 'checksum' }] : [];
      return Promise.resolve([found, []]);
    }
    if (sql.startsWith('ALTER TABLE schema_migrations ADD COLUMN checksum')) {
      ledger.hasChecksumColumn = true;
      return Promise.resolve([{}, []]);
    }
    if (sql.startsWith('SELECT name, checksum FROM schema_migrations')) {
      const rows = ledger.rows.map((row) => ({ name: row.name, checksum: row.checksum }));
      return Promise.resolve([rows, []]);
    }
    if (sql.startsWith('INSERT INTO schema_migrations')) {
      const [name, checksum] = params as [string, string];
      ledger.rows.push({ name, checksum });
      return Promise.resolve([{}, []]);
    }
    if (sql.startsWith('UPDATE schema_migrations SET checksum')) {
      const [checksum, name] = params as [string, string];
      const row = ledger.rows.find((r) => r.name === name);
      if (row) row.checksum = checksum;
      return Promise.resolve([{}, []]);
    }
    if (sql.startsWith('DELETE FROM schema_migrations')) {
      const [name] = params as [string];
      ledger.rows = ledger.rows.filter((r) => r.name !== name);
      return Promise.resolve([{}, []]);
    }
    return Promise.resolve([[], []]);
  };

  const pool = { query: answer } as unknown as DbPool;
  return { pool, statements, ledger };
}
