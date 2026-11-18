import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../../src/db/migrate-command.js';
import type { DbPool } from '../../src/db/pool.js';
import { emptyLedger, fakeMigrationPool, type FakeLedger } from '../helpers/fake-migration-pool.js';

// The migration command: `up`, `down <n>` and `status`. Exit codes: 0 done, 1 refused by the
// runner (changed file, missing down script), 2 bad arguments.

const MIGRATIONS = join(import.meta.dirname, '..', '..', 'src', 'db', 'migrations');

async function fullLedger(): Promise<FakeLedger> {
  const files = (await readdir(MIGRATIONS)).filter((f) => f.endsWith('.sql')).sort();
  const rows = [];
  for (const file of files) {
    const checksum = createHash('sha256')
      .update(await readFile(join(MIGRATIONS, file)))
      .digest('hex');
    rows.push({ name: file, checksum });
  }
  return { rows, hasChecksumColumn: true };
}

interface RunResult {
  code: number;
  out: string[];
  err: string[];
  ledger: FakeLedger;
}

async function run(argv: string[], ledger: FakeLedger = emptyLedger()): Promise<RunResult> {
  const { pool } = fakeMigrationPool(ledger);
  const out: string[] = [];
  const err: string[] = [];
  const code = await runCli(argv, { pool, out: (l) => out.push(l), err: (l) => err.push(l) });
  return { code, out, err, ledger };
}

describe('runCli', () => {
  it('up applies the pending files and says which ones', async () => {
    const { code, out } = await run(['up']);
    expect(code).toBe(0);
    expect(out[0]).toMatch(/^applied: 0001_identity_schema\.sql, /);
  });

  it('up says so when nothing is pending', async () => {
    const { code, out } = await run(['up'], await fullLedger());
    expect(code).toBe(0);
    expect(out).toEqual(['nothing to apply']);
  });

  it('down <n> reverts the newest n and names them', async () => {
    const { code, out, ledger } = await run(['down', '2'], await fullLedger());
    expect(code).toBe(0);
    expect(out[0]).toBe('reverted: 0010_ops_audit_log.sql, 0009_ordering_orders.sql');
    expect(ledger.rows).toHaveLength(8);
  });

  it('down with no count or a bad count prints usage and exits 2 without touching the database', async () => {
    for (const argv of [['down'], ['down', '0'], ['down', 'two'], ['down', '1.5']]) {
      const { code, err, ledger } = await run(argv, await fullLedger());
      expect(code).toBe(2);
      expect(err[0]).toMatch(/^usage: /);
      expect(ledger.rows).toHaveLength(10);
    }
  });

  it('status prints one line per file with its state', async () => {
    const ledger = await fullLedger();
    ledger.rows = ledger.rows.slice(0, 1);
    const { code, out } = await run(['status'], ledger);
    expect(code).toBe(0);
    expect(out[0]).toBe('applied  0001_identity_schema.sql');
    expect(out[1]).toBe('pending  0002_staff_sessions.sql');
    expect(out).toHaveLength(10);
  });

  it('exits 1 with the reason when the runner refuses', async () => {
    const ledger = await fullLedger();
    if (ledger.rows[0]) ledger.rows[0].checksum = '0'.repeat(64);
    const { code, err } = await run(['up'], ledger);
    expect(code).toBe(1);
    expect(err[0]).toMatch(/0001_identity_schema\.sql/);
  });

  it('lets an unexpected failure such as a lost database connection propagate', async () => {
    const lost = { query: () => Promise.reject(new Error('connection lost')) } as unknown as DbPool;
    await expect(
      runCli(['status'], { pool: lost, out: () => undefined, err: () => undefined }),
    ).rejects.toThrow('connection lost');
  });

  it('prints usage and exits 2 for no command or an unknown one', async () => {
    for (const argv of [[], ['sideways']]) {
      const { code, err } = await run(argv);
      expect(code).toBe(2);
      expect(err[0]).toMatch(/^usage: /);
    }
  });
});
