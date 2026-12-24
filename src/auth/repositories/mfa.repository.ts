import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

export interface MfaFactor {
  sealedSecret: Buffer;
  confirmed: boolean;
  lastUsedStep: number;
}

/** What a person has to prove who they are after the first step. */
export interface StoredFactors {
  totpEnabled: boolean;
  passkeys: number;
  recoveryCodesLeft: number;
}

export async function readFactors(db: Db, userId: string): Promise<StoredFactors> {
  const factor = await findFactor(db, userId);
  const [rows] = await db.query<RowDataPacket[]>(
    'SELECT COUNT(*) AS total FROM passkeys WHERE user_id = ?',
    [userId],
  );
  return {
    totpEnabled: factor?.confirmed === true,
    passkeys: Number(rows[0]?.['total']),
    recoveryCodesLeft: await countRecoveryCodes(db, userId),
  };
}

/** Reads the factors and holds them until the transaction ends, so two changes cannot cross. */
export async function lockFactors(db: Db, userId: string): Promise<StoredFactors> {
  await db.query('SELECT id FROM users WHERE id = ? FOR UPDATE', [userId]);
  return readFactors(db, userId);
}

export async function findFactor(db: Db, userId: string): Promise<MfaFactor | null> {
  const [rows] = await db.query<RowDataPacket[]>(
    'SELECT secret, confirmed_at, last_used_step FROM mfa_factors WHERE user_id = ?',
    [userId],
  );
  const row = rows[0];
  if (row === undefined) return null;
  return {
    sealedSecret: row['secret'] as Buffer,
    confirmed: row['confirmed_at'] !== null,
    lastUsedStep: Number(row['last_used_step']),
  };
}

/** Stores a new secret to confirm. Answers false when a confirmed factor is already there. */
export async function savePendingFactor(db: Db, userId: string, secret: Buffer): Promise<boolean> {
  await db.execute(
    `INSERT INTO mfa_factors (user_id, secret) VALUES (?, ?)
     ON DUPLICATE KEY UPDATE secret = IF(confirmed_at IS NULL, VALUES(secret), secret)`,
    [userId, secret],
  );
  const factor = await findFactor(db, userId);
  return factor?.sealedSecret.equals(secret) === true;
}

export async function confirmFactor(
  db: Db,
  userId: string,
  secret: Buffer,
  step: number,
  at: Date,
): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE mfa_factors SET confirmed_at = ?, last_used_step = ?
      WHERE user_id = ? AND secret = ? AND confirmed_at IS NULL`,
    [at, step, userId, secret],
  );
  return result.affectedRows === 1;
}

/** Marks a step as used. Answers false when this step, or a later one, was used before. */
export async function useStep(db: Db, userId: string, step: number): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    'UPDATE mfa_factors SET last_used_step = ? WHERE user_id = ? AND last_used_step < ?',
    [step, userId, step],
  );
  return result.affectedRows === 1;
}

export async function deleteRecoveryCodes(db: Db, userId: string): Promise<void> {
  await db.execute('DELETE FROM recovery_codes WHERE user_id = ?', [userId]);
}

export async function deleteFactor(db: Db, userId: string): Promise<void> {
  await db.execute('DELETE FROM mfa_factors WHERE user_id = ?', [userId]);
}

export async function replaceRecoveryCodes(
  db: Db,
  userId: string,
  hashes: Buffer[],
): Promise<void> {
  await deleteRecoveryCodes(db, userId);
  await db.query('INSERT INTO recovery_codes (user_id, code_hash) VALUES ?', [
    hashes.map((hash) => [userId, hash]),
  ]);
}

export async function useRecoveryCode(
  db: Db,
  userId: string,
  hash: Buffer,
  at: Date,
): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE recovery_codes SET used_at = ?
      WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
    [at, userId, hash],
  );
  return result.affectedRows === 1;
}

export async function countRecoveryCodes(db: Db, userId: string): Promise<number> {
  const [rows] = await db.query<RowDataPacket[]>(
    'SELECT COUNT(*) AS total FROM recovery_codes WHERE user_id = ? AND used_at IS NULL',
    [userId],
  );
  return Number(rows[0]?.['total']);
}
