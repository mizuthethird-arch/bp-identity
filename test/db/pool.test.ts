import { afterAll, describe, expect, it } from 'vitest';
import { createPool, pingDb } from '../../src/db/pool.js';
import { parseEnv } from '../../src/config/env.js';

const env = parseEnv(process.env);
const pool = createPool(env);

afterAll(async () => {
  await pool.end();
});

describe('pingDb', () => {
  it('returns true when MySQL answers SELECT 1', async () => {
    await expect(pingDb(pool)).resolves.toBe(true);
  });

  it('returns false when the database is unreachable', async () => {
    const unreachable = createPool({
      ...env,
      DB_HOST: '127.0.0.1',
      DB_PORT: 1,
      DB_CONNECTION_LIMIT: 1,
    });
    try {
      await expect(pingDb(unreachable)).resolves.toBe(false);
    } finally {
      await unreachable.end();
    }
  });
});
