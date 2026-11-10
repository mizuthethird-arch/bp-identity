import { describe, expect, it } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import { seedFirstVenue } from '../../src/db/seed/reference-data.js';

describe('seedFirstVenue', () => {
  it('refuses to seed roles when no venue exists yet', async () => {
    const pool = { query: () => Promise.resolve([[], []]) } as unknown as DbPool;
    await expect(seedFirstVenue(pool)).rejects.toThrow('No venue exists yet');
  });
});

describe('seedFirstVenue with a venue', () => {
  it('seeds the first venue and returns its id', async () => {
    const executed: string[] = [];
    const pool = {
      query: () => Promise.resolve([[{ id: 'venue-1' }], []]),
      execute: (sql: string) => {
        executed.push(sql);
        return Promise.resolve([[], []]);
      },
    } as unknown as DbPool;
    await expect(seedFirstVenue(pool)).resolves.toBe('venue-1');
    expect(executed.some((sql) => sql.includes('INSERT IGNORE INTO identity_permissions'))).toBe(
      true,
    );
  });
});
