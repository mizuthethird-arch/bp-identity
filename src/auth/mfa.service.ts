import { randomInt } from 'node:crypto';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction, type Db } from '../db/transaction.js';
import { hashKey, type RateLimitStore } from '../middleware/rate-limit.js';
import {
  confirmFactor,
  countRecoveryCodes,
  deleteFactor,
  deleteRecoveryCodes,
  findFactor,
  lockFactors,
  replaceRecoveryCodes,
  savePendingFactor,
  useRecoveryCode,
  useStep,
} from './repositories/mfa.repository.js';
import type { SecretBox } from './secret-box.js';
import { matchingStep, newTotpSecret, otpauthUrl, toBase32 } from './totp.js';

const ISSUER = 'Bar Praza';
const MAX_WRONG_CODES = 5;
const WRONG_CODE_WINDOW_MS = 15 * 60 * 1000;
const RECOVERY_CODES = 10;
const RECOVERY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

/** A code of the authenticator app, or one recovery code. */
export type SecondFactor = { code: string } | { recoveryCode: string };

export type FactorFailure =
  | { ok: false; reason: 'invalid_code' | 'not_enrolled' | 'already_enabled' | 'last_factor' }
  | { ok: false; reason: 'rate_limited'; retryAfterSeconds: number };

export type FactorCheck = { ok: true } | FactorFailure;
export type RecoveryCodesResult = { ok: true; recoveryCodes: string[] } | FactorFailure;

/** The person changing their own factor. */
export interface FactorOwner {
  userId: string;
  staffId: string;
}

export interface MfaService {
  state(userId: string): Promise<{ totpEnabled: boolean; recoveryCodesLeft: number }>;
  /** Null when an authenticator is already on. */
  enrol(userId: string, email: string): Promise<{ secret: string; otpauthUrl: string } | null>;
  /** With firstOnly it is refused once the person has any other factor. */
  confirm(owner: FactorOwner, code: string, firstOnly?: boolean): Promise<RecoveryCodesResult>;
  /** With required the last factor stays, and the recovery codes stay with the passkeys. */
  disable(owner: FactorOwner, factor: SecondFactor, required: boolean): Promise<FactorCheck>;
  issueRecoveryCodes(db: Db, userId: string): Promise<string[]>;
  renewRecoveryCodes(owner: FactorOwner, factor: SecondFactor): Promise<RecoveryCodesResult>;
  /** Checks and uses up a second factor. Five wrong codes in 15 minutes lock the check. */
  verify(userId: string, factor: SecondFactor): Promise<FactorCheck>;
}

export interface MfaDeps {
  pool: DbPool;
  audit: AuditLogger;
  box: SecretBox;
  limits: RateLimitStore;
  now?: () => Date;
}

const INVALID: FactorFailure = { ok: false, reason: 'invalid_code' };
const NOT_ENROLLED: FactorFailure = { ok: false, reason: 'not_enrolled' };

function newRecoveryCode(): string {
  const letters = Array.from({ length: 10 }, () =>
    RECOVERY_ALPHABET.charAt(randomInt(RECOVERY_ALPHABET.length)),
  ).join('');
  return `${letters.slice(0, 5)}-${letters.slice(5)}`;
}

function normaliseRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/** The authenticator app and the recovery codes of a staff member. */
export function createMfaService(deps: MfaDeps): MfaService {
  const { pool, audit, box } = deps;
  const now = deps.now ?? ((): Date => new Date());

  /** Runs a check that counts only when it is wrong, and stops after five wrong ones. */
  async function limited(userId: string, check: () => Promise<boolean>): Promise<FactorCheck> {
    const key = `mfa-code:${hashKey(userId)}`;
    const hit = await deps.limits.hit(key, WRONG_CODE_WINDOW_MS);
    if (hit.count > MAX_WRONG_CODES) {
      return {
        ok: false,
        reason: 'rate_limited',
        retryAfterSeconds: Math.ceil(hit.resetMs / 1000),
      };
    }
    if (!(await check())) return INVALID;
    await deps.limits.undo(key);
    return { ok: true };
  }

  async function issueRecoveryCodes(db: Db, userId: string): Promise<string[]> {
    const codes = Array.from({ length: RECOVERY_CODES }, newRecoveryCode);
    const hashes = codes.map((code) => box.hash(normaliseRecoveryCode(code)));
    await replaceRecoveryCodes(db, userId, hashes);
    return codes;
  }

  async function verify(userId: string, factor: SecondFactor): Promise<FactorCheck> {
    const stored = await findFactor(pool, userId);
    const enabled = stored?.confirmed === true;
    if ('recoveryCode' in factor) {
      if (!enabled && (await countRecoveryCodes(pool, userId)) === 0) return NOT_ENROLLED;
      const hash = box.hash(normaliseRecoveryCode(factor.recoveryCode));
      return limited(userId, () => useRecoveryCode(pool, userId, hash, now()));
    }
    if (!enabled) return NOT_ENROLLED;
    return limited(userId, async () => {
      const secret = box.open(stored.sealedSecret, userId);
      const step = matchingStep(secret, factor.code, now(), stored.lastUsedStep);
      return step !== null && useStep(pool, userId, step);
    });
  }

  return {
    verify,
    issueRecoveryCodes,

    async state(userId) {
      const factor = await findFactor(pool, userId);
      return {
        totpEnabled: factor?.confirmed === true,
        recoveryCodesLeft: await countRecoveryCodes(pool, userId),
      };
    },

    async enrol(userId, email) {
      const secret = newTotpSecret();
      if (!(await savePendingFactor(pool, userId, box.seal(secret, userId)))) return null;
      return { secret: toBase32(secret), otpauthUrl: otpauthUrl(secret, ISSUER, email) };
    },

    async confirm(owner, code, firstOnly = false) {
      const stored = await findFactor(pool, owner.userId);
      if (stored === null) return NOT_ENROLLED;
      if (stored.confirmed) return { ok: false, reason: 'already_enabled' };

      const secret = box.open(stored.sealedSecret, owner.userId);
      const step = matchingStep(secret, code, now(), stored.lastUsedStep);
      const check = await limited(owner.userId, () => Promise.resolve(step !== null));
      if (!check.ok) return check;

      return withTransaction(pool, async (conn): Promise<RecoveryCodesResult> => {
        const { passkeys } = await lockFactors(conn, owner.userId);
        if (firstOnly && passkeys > 0) return { ok: false, reason: 'already_enabled' };
        if (!(await confirmFactor(conn, owner.userId, stored.sealedSecret, Number(step), now()))) {
          return { ok: false, reason: 'already_enabled' };
        }
        await audit.record({ type: 'mfa.enabled', ...owner }, conn);
        return { ok: true, recoveryCodes: await issueRecoveryCodes(conn, owner.userId) };
      });
    },

    async disable(owner, factor, required) {
      const check = await verify(owner.userId, factor);
      if (!check.ok) return check;
      return withTransaction(pool, async (conn): Promise<FactorCheck> => {
        const { totpEnabled, passkeys } = await lockFactors(conn, owner.userId);
        if (!totpEnabled) return NOT_ENROLLED;
        if (required && passkeys === 0) return { ok: false, reason: 'last_factor' };
        await deleteFactor(conn, owner.userId);
        if (!required) await deleteRecoveryCodes(conn, owner.userId);
        await audit.record({ type: 'mfa.disabled', ...owner }, conn);
        return check;
      });
    },

    async renewRecoveryCodes(owner, factor) {
      const check = await verify(owner.userId, factor);
      if (!check.ok) return check;
      return withTransaction(pool, async (conn): Promise<RecoveryCodesResult> => {
        const recoveryCodes = await issueRecoveryCodes(conn, owner.userId);
        await audit.record({ type: 'mfa.recovery_codes_renewed', ...owner }, conn);
        return { ok: true, recoveryCodes };
      });
    },
  };
}
