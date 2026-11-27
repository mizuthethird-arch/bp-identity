import type { DbPool } from '../../src/db/pool.js';

/** Removes a floor test user and everything that points at it, so a rerun starts clean. */
export async function removeFloorUser(pool: DbPool, email: string): Promise<void> {
  await pool.query(
    'DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?))',
    [email],
  );
  await pool.query('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?)', [
    email,
  ]);
  await pool.query(
    'DELETE FROM venue_order_pauses WHERE paused_by IN (SELECT id FROM staff_members WHERE user_id IN (SELECT id FROM users WHERE email = ?))',
    [email],
  );
  await pool.query(
    'DELETE FROM staff_members WHERE user_id IN (SELECT id FROM users WHERE email = ?)',
    [email],
  );
  await pool.query('DELETE FROM users WHERE email = ?', [email]);
}
