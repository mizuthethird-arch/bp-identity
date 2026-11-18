import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Every migration has a reversal script, and every reversal has a migration. A migration
// without its down file fails the gate, so no schema change can ship without a rollback path.

const ROOT = join(import.meta.dirname, '..', '..', 'src', 'db', 'migrations');
const DOWN = join(ROOT, 'down');

function upNames(): string[] {
  return readdirSync(ROOT)
    .filter((f) => f.endsWith('.sql'))
    .sort();
}

function downNames(): string[] {
  return readdirSync(DOWN)
    .filter((f) => f.endsWith('.down.sql'))
    .sort();
}

describe('migration files', () => {
  it('has a down script for every up migration', () => {
    const downs = new Set(downNames());
    const missing = upNames()
      .map((up) => up.replace(/\.sql$/, '.down.sql'))
      .filter((expected) => !downs.has(expected));
    expect(missing).toEqual([]);
  });

  it('has no down script without a matching up migration', () => {
    const ups = new Set(upNames());
    const orphans = downNames()
      .map((down) => down.replace(/\.down\.sql$/, '.sql'))
      .filter((expected) => !ups.has(expected));
    expect(orphans).toEqual([]);
  });
});
