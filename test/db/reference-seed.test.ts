import { describe, expect, it } from 'vitest';
import { OWNER_LOCKED_PERMISSIONS } from '../../src/auth/permissions.js';
import type { DbPool } from '../../src/db/pool.js';
import { seedFirstVenue, seedReferenceData } from '../../src/db/seed/reference-data.js';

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
    expect(executed.some((sql) => sql.includes('INTO permissions'))).toBe(true);
  });
});

describe('seedReferenceData owner-locked flags', () => {
  it('writes owner_locked for exactly the owner-locked permissions', async () => {
    const flags = new Map<string, number>();
    const pool = {
      execute: (sql: string, params: unknown[]) => {
        if (sql.includes('INTO permissions')) flags.set(String(params[0]), Number(params[3]));
        return Promise.resolve([[], []]);
      },
    } as unknown as DbPool;

    await seedReferenceData(pool, 'venue-1');

    expect(flags.size).toBe(30);
    const locked = [...flags].filter(([, flag]) => flag === 1).map(([key]) => key);
    expect(locked.sort()).toEqual([...OWNER_LOCKED_PERMISSIONS].sort());
  });

  it('refreshes the flag of permissions that already exist', async () => {
    const executed: string[] = [];
    const pool = {
      execute: (sql: string) => {
        executed.push(sql);
        return Promise.resolve([[], []]);
      },
    } as unknown as DbPool;

    await seedReferenceData(pool, 'venue-1');

    const upsert = executed.find((sql) => sql.includes('INTO permissions'));
    expect(upsert).toContain('ON DUPLICATE KEY UPDATE owner_locked = VALUES(owner_locked)');
  });
});
