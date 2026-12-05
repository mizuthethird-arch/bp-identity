import type { SessionDenylist } from '@barpraza/service-kit';
import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

let denylist: Pick<SessionDenylist, 'add'> | undefined;

/** The shared list every other service and the gateway check. Without it only identity knows a session ended. */
export function useSessionDenylist(next: Pick<SessionDenylist, 'add'> | undefined): void {
  denylist = next;
}

/**
 * Ends the live sessions with this value and returns how many ended. Their ids go to the denylist
 * first, so a Valkey failure fails the revocation instead of leaving a token usable.
 */
export async function endSessions(
  db: Db,
  column: 'id' | 'device_id' | 'user_id' | 'staff_id',
  value: string,
  at: Date,
): Promise<number> {
  const [rows] = await db.execute<RowDataPacket[]>(
    `SELECT id FROM sessions WHERE ${column} = ? AND revoked_at IS NULL`,
    [value],
  );
  if (rows.length === 0) return 0;
  const ids = rows.map((row) => String(row['id']));
  await denylist?.add(ids);
  await db.execute(
    `UPDATE sessions SET revoked_at = ? WHERE ${column} = ? AND revoked_at IS NULL`,
    [at, value],
  );
  return ids.length;
}
