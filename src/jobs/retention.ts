import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';

const BATCH = 500;

interface OldRows {
  select: string;
  deletes: string[];
}

const SESSIONS: OldRows = {
  select: `SELECT id FROM sessions
            WHERE LEAST(expires_at, COALESCE(revoked_at, expires_at)) < DATE_SUB(?, INTERVAL 30 DAY) LIMIT ?`,
  deletes: [
    'DELETE FROM refresh_tokens WHERE session_id IN (?)',
    'DELETE FROM sessions WHERE id IN (?)',
  ],
};

const MAGIC_LINKS: OldRows = {
  select: 'SELECT id FROM magic_links WHERE expires_at < DATE_SUB(?, INTERVAL 30 DAY) LIMIT ?',
  deletes: [
    'DELETE FROM magic_link_codes WHERE magic_link_id IN (?)',
    'DELETE FROM magic_links WHERE id IN (?)',
  ],
};

/** Deletes old rows in batches, each batch with the rows that depend on it in one transaction. */
async function deleteOld(pool: DbPool, { select, deletes }: OldRows, now: Date): Promise<number> {
  const next = async (): Promise<string[]> => {
    const [rows] = await pool.query<RowDataPacket[]>(select, [now, BATCH]);
    return rows.map((row) => String(row['id']));
  };
  let deleted = 0;
  for (let ids = await next(); ids.length > 0; ids = await next()) {
    await withTransaction(pool, async (tx) => {
      for (const sql of deletes) await tx.query(sql, [ids]);
    });
    deleted += ids.length;
  }
  return deleted;
}

/** Deletes sessions and sign-in links 30 days after they end, and sign-in attempts after 12 months. */
export async function forgetOldAccess(
  pool: DbPool,
  now = new Date(),
): Promise<{ sessions: number; magicLinks: number; attempts: number }> {
  const sessions = await deleteOld(pool, SESSIONS, now);
  const magicLinks = await deleteOld(pool, MAGIC_LINKS, now);
  const [attempts] = await pool.query<ResultSetHeader>(
    'DELETE FROM auth_attempts WHERE created_at < DATE_SUB(?, INTERVAL 12 MONTH)',
    [now],
  );
  return { sessions, magicLinks, attempts: attempts.affectedRows };
}

const FORMER_STAFF_NAME = 'Antigua persona del equipo';

/** Replaces the name of the staff who left more than the years ago. Their rows stay for the history. */
export async function forgetFormerStaff(
  pool: DbPool,
  years: number,
  now = new Date(),
): Promise<{ formerStaff: number }> {
  return withTransaction(pool, async (tx) => {
    await tx.query(
      `UPDATE users SET display_name = ?
        WHERE kind = 'staff'
          AND id IN (SELECT user_id FROM staff_members WHERE deleted_at < DATE_SUB(?, INTERVAL ? YEAR))
          AND NOT EXISTS (SELECT 1 FROM staff_members sm WHERE sm.user_id = users.id
                            AND (sm.deleted_at IS NULL OR sm.deleted_at >= DATE_SUB(?, INTERVAL ? YEAR)))`,
      [FORMER_STAFF_NAME, now, years, now, years],
    );
    const [staff] = await tx.query<ResultSetHeader>(
      `UPDATE staff_members SET display_name = ?
        WHERE deleted_at < DATE_SUB(?, INTERVAL ? YEAR) AND display_name <> ?`,
      [FORMER_STAFF_NAME, now, years, FORMER_STAFF_NAME],
    );
    return { formerStaff: staff.affectedRows };
  });
}
