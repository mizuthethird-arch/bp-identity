import { describe, expect, it } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import { seedFirstVenue } from '../../src/db/seed/reference-data.js';

describe('seedFirstVenue', () => {
  it('refuses to seed roles when no venue exists yet', async () => {
    const pool = { query: () => Promise.resolve([[], []]) } as unknown as DbPool;
    await expect(seedFirstVenue(pool)).rejects.toThrow('No venue exists yet');
  });
});
