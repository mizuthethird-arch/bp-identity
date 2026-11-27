import argon2 from 'argon2';
import { createHash } from 'node:crypto';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { checkNewPin, type PinProblem } from './pin-policy.js';
import {
  countRequestsForSubject,
  recordAuthAttempt,
} from './repositories/auth-attempt.repository.js';
import { findStaffPin, setStaffPinHash } from './repositories/staff-pin.repository.js';
import { resetDevicePinFailures } from './repositories/device-token.repository.js';

const HOUR_MS = 60 * 60 * 1000;
const SETS_PER_HOUR = 5;

export interface SelfPinServiceDeps {
  pool: DbPool;
  audit: AuditLogger;
  now?: () => Date;
}

export interface SetOwnPinInput {
  userId: string;
  staffId: string;
  pin: string;
  ipHash: Buffer | null;
  /** The remembered device the request carried, when it belongs to this person. */
  deviceId: string | null;
}

export type SetOwnPinResult =
  | { ok: true }
  | { ok: false; reason: 'rate_limited'; retryAfterSeconds: number }
  | { ok: false; reason: 'weak_pin'; problems: PinProblem[] };

export interface SelfPinService {
  setOwnPin(input: SetOwnPinInput): Promise<SetOwnPinResult>;
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** True when the stored argon2 hash matches the PIN. A malformed hash never matches. */
async function matchesStoredPin(pinHash: Buffer, pin: string): Promise<boolean> {
  try {
    return await argon2.verify(pinHash.toString('utf8'), pin);
  } catch {
    return false;
  }
}

/**
 * Lets a person who signed in with a password or a magic link set their own PIN. The
 * PIN is stored as an argon2 hash. Setting it clears the staff lock and the lock of the
 * current device, in one transaction. The PIN itself is never logged or returned.
 */
export function createSelfPinService(deps: SelfPinServiceDeps): SelfPinService {
  const { pool, audit } = deps;
  const now = deps.now ?? ((): Date => new Date());

  async function setOwnPin(input: SetOwnPinInput): Promise<SetOwnPinResult> {
    const at = now();
    // Every call counts, weak or not, so the limit cannot be used to guess PINs.
    const subjectKey = sha256Hex(input.staffId);
    const recent = await countRequestsForSubject(
      pool,
      'pin_self',
      'requested',
      subjectKey,
      new Date(at.getTime() - HOUR_MS),
    );
    if (recent >= SETS_PER_HOUR) {
      await recordAuthAttempt(pool, {
        kind: 'pin_self',
        subjectKey,
        ipHash: input.ipHash,
        outcome: 'rate_limited',
        at,
      });
      return { ok: false, reason: 'rate_limited', retryAfterSeconds: HOUR_MS / 1000 };
    }
    await recordAuthAttempt(pool, {
      kind: 'pin_self',
      subjectKey,
      ipHash: input.ipHash,
      outcome: 'requested',
      at,
    });

    const current = await findStaffPin(pool, input.staffId);
    const isCurrent =
      current !== null &&
      /^\d{4}$/.test(input.pin) &&
      (await matchesStoredPin(current.pinHash, input.pin));
    const problems = checkNewPin(input.pin, isCurrent);
    if (problems.length > 0) return { ok: false, reason: 'weak_pin', problems };

    const pinHash = await argon2.hash(input.pin);
    await withTransaction(pool, async (conn) => {
      await setStaffPinHash(conn, input.staffId, Buffer.from(pinHash, 'utf8'), at, input.staffId);
      if (input.deviceId !== null) {
        await resetDevicePinFailures(conn, input.deviceId);
      }
      await audit.record(
        { type: 'pin.self_reset', staffId: input.staffId, userId: input.userId },
        conn,
      );
    });
    return { ok: true };
  }

  return { setOwnPin };
}
