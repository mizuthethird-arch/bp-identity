import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

export type PairingKind = 'console_tablet' | 'staff_phone' | 'display_screen';

export interface NewPairingCode {
  id: string;
  venueId: string;
  codeHash: Buffer;
  kind: PairingKind;
  name: string;
  createdBy: string;
  createdAt: Date;
  expiresAt: Date;
}

export interface PairingCodeRecord {
  venueId: string;
  kind: PairingKind;
  name: string;
  createdBy: string;
}

interface PairingCodeRow extends RowDataPacket {
  venue_id: string;
  kind: PairingKind;
  name: string;
  created_by: string;
}

/**
 * Stores a new code only when no row already holds its hash, so a code that an
 * earlier row used is never reused. Returns false when the hash is taken.
 */
export async function insertPairingCode(db: Db, code: NewPairingCode): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    `INSERT INTO device_pairing_codes
       (id, venue_id, code_hash, kind, name, created_by, created_at, expires_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?
       FROM DUAL
      WHERE NOT EXISTS (SELECT 1 FROM device_pairing_codes WHERE code_hash = ?)`,
    [
      code.id,
      code.venueId,
      code.codeHash,
      code.kind,
      code.name,
      code.createdBy,
      code.createdAt,
      code.expiresAt,
      code.codeHash,
    ],
  );
  return result.affectedRows === 1;
}

/**
 * Consumes a code that is unused and not yet expired. The single UPDATE is the
 * claim: of two concurrent callers only one changes the row, and only that one
 * gets the record back.
 */
export async function consumePairingCode(
  db: Db,
  codeHash: Buffer,
  at: Date,
): Promise<PairingCodeRecord | null> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE device_pairing_codes
        SET used_at = ?
      WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`,
    [at, codeHash, at],
  );
  if (result.affectedRows !== 1) {
    return null;
  }

  const [rows] = await db.execute<PairingCodeRow[]>(
    `SELECT venue_id, kind, name, created_by
       FROM device_pairing_codes
      WHERE code_hash = ?`,
    [codeHash],
  );
  const row = rows[0] as PairingCodeRow;
  return {
    venueId: row.venue_id,
    kind: row.kind,
    name: row.name,
    createdBy: row.created_by,
  };
}
