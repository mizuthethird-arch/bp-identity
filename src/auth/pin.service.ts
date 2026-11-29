import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import {
  findStaffPin,
  recordPinFailure,
  resetPinFailures,
  setStaffPinHash,
} from './repositories/staff-pin.repository.js';

export class PinFormatError extends Error {
  readonly code = 'pin_format';

  constructor() {
    super('PIN must be 4 to 8 digits');
    this.name = 'PinFormatError';
  }
}

export type PinVerifyResult =
  | { ok: true }
  | { ok: false; reason: 'wrong_pin'; attemptsLeft: number }
  | { ok: false; reason: 'locked'; lockedUntil: Date }
  | { ok: false; reason: 'no_pin' };

export interface PinServiceDeps {
  pool: DbPool;
  maxAttempts?: number; // default 5
  lockMinutes?: number; // default 15
  now?: () => Date;
}

export interface PinService {
  verify(staffId: string, pin: string): Promise<PinVerifyResult>;
  setPin(staffId: string, pin: string): Promise<void>;
  /** Clears the failure count and any staff-level lock. Used after a password sign-in. */
  resetLock(staffId: string): Promise<void>;
}

const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_LOCK_MINUTES = 15;
const MAX_LOCK_MINUTES = 24 * 60;
const PIN_PATTERN = /^\d{4,8}$/;
const MINUTE_MS = 60_000;

// Missing PIN rows are verified against a real argon2 hash of a random secret so
// their response time matches a wrong PIN. Keeps "no pin" unobservable by timing.
const DUMMY_HASH_PROMISE = argon2.hash(randomUUID());

function decodePinHash(pinHash: Buffer): string {
  return pinHash.toString('utf8');
}

async function verifyPin(pinHash: Buffer | null, pin: string): Promise<boolean> {
  try {
    return await argon2.verify(pinHash ? decodePinHash(pinHash) : await DUMMY_HASH_PROMISE, pin);
  } catch {
    return false;
  }
}

/**
 * Staff PIN sign-in. Business rules only: SQL lives in the repository and the
 * PIN itself never leaves this module — only its argon2 hash is persisted.
 */
export function createPinService(deps: PinServiceDeps): PinService {
  const { pool } = deps;
  const maxAttempts = deps.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const lockMinutes = deps.lockMinutes ?? DEFAULT_LOCK_MINUTES;
  const now = deps.now ?? ((): Date => new Date());

  // Each failure after the first lock doubles the lock, up to a day, so slow guessing stalls.
  function lockUntilFor(at: Date, failures: number): Date {
    const doublings = Math.min(failures - maxAttempts, 16);
    const minutes = Math.min(lockMinutes * 2 ** doublings, MAX_LOCK_MINUTES);
    return new Date(at.getTime() + minutes * MINUTE_MS);
  }

  async function verify(staffId: string, pin: string): Promise<PinVerifyResult> {
    const row = await findStaffPin(pool, staffId);
    const at = now();

    // A correct PIN entered during an active lock is still rejected, and the
    // PIN is not even checked (no argon2 work, no counter movement).
    // An expired lock falls through as unlocked.
    if (row?.lockedUntil && row.lockedUntil.getTime() > at.getTime()) {
      return { ok: false, reason: 'locked', lockedUntil: row.lockedUntil };
    }

    const pinOk = await verifyPin(row?.pinHash ?? null, pin);

    if (!row) {
      return { ok: false, reason: 'no_pin' };
    }

    if (pinOk) {
      await resetPinFailures(pool, staffId, at);
      return { ok: true };
    }

    // The lock must be written in the same UPDATE that bumps the counter, so it is
    // armed from the count we just read plus one. The authoritative count returned
    // by the repository decides the result.
    const lockUntil =
      row.failedAttempts + 1 >= maxAttempts ? lockUntilFor(at, row.failedAttempts + 1) : null;
    const failures = await recordPinFailure(pool, staffId, at, lockUntil);

    if (failures >= maxAttempts) {
      return { ok: false, reason: 'locked', lockedUntil: lockUntilFor(at, failures) };
    }

    return { ok: false, reason: 'wrong_pin', attemptsLeft: maxAttempts - failures };
  }

  async function setPin(staffId: string, pin: string): Promise<void> {
    if (!PIN_PATTERN.test(pin)) {
      throw new PinFormatError();
    }

    const pinHash = await argon2.hash(pin);
    await setStaffPinHash(pool, staffId, Buffer.from(pinHash, 'utf8'), now());
  }

  async function resetLock(staffId: string): Promise<void> {
    await resetPinFailures(pool, staffId, now());
  }

  return { verify, setPin, resetLock };
}
