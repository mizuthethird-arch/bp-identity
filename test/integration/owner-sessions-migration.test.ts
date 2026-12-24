import { afterEach, describe, expect, it } from 'vitest';
import type { RowDataPacket } from 'mysql2';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { migrateDown, runMigrations } from '../helpers/migrate.js';
import { fullSession, openSessions, ownerSuite } from '../helpers/owner-factor.js';
import { addPerson } from '../helpers/security-client.js';

const suite = ownerSuite();

afterEach(async () => {
  await runMigrations(suite.pool);
});

async function revokedAt(userId: string): Promise<unknown> {
  const [rows] = await suite.pool.query<RowDataPacket[]>(
    'SELECT revoked_at FROM sessions WHERE user_id = ?',
    [userId],
  );
  return rows[0]?.['revoked_at'];
}

describe('migration 0020', () => {
  it('ends the live sessions of the owners once, and leaves the other roles', async () => {
    const { pool, owner } = suite;
    const floor = await addPerson(pool, ROLE_IDS.floor);
    const kitchen = await addPerson(pool, ROLE_IDS.kitchen);
    const gone = await addPerson(pool, ROLE_IDS.owner);
    expect((await migrateDown(pool, 1)).join()).toContain('0020_');

    const client = await fullSession(suite);
    for (const person of [floor, kitchen, gone]) await fullSession(suite, person);
    await pool.query(`UPDATE sessions SET expires_at = '2099-01-01 00:00:00'`);
    const earlier = new Date('2026-12-01T10:00:00Z');
    await pool.query('UPDATE sessions SET revoked_at = ? WHERE user_id = ?', [
      earlier,
      gone.userId,
    ]);
    const before = await revokedAt(gone.userId);

    expect((await runMigrations(pool)).join()).toContain('0020_');
    expect(await openSessions(pool, owner)).toBe(0);
    expect(await openSessions(pool, floor)).toBe(1);
    expect(await openSessions(pool, kitchen)).toBe(1);
    expect(await revokedAt(gone.userId)).toEqual(before);
    expect((await client.send('get', '/staff/auth/me')).status).toBe(401);

    await fullSession(suite);
    await runMigrations(pool);
    expect(await openSessions(pool, owner)).toBe(1);
  });
});
