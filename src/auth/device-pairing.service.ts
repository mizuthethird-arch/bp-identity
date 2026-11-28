import { createHmac, randomBytes, randomInt, randomUUID } from 'node:crypto';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction, type Db } from '../db/transaction.js';
import { hashDeviceToken } from './device-token.service.js';
import {
  consumePairingCode,
  insertPairingCode,
  type PairingKind,
} from './repositories/device-pairing.repository.js';
import { insertPairedDevice } from './repositories/device.repository.js';

const MINUTE_MS = 60 * 1000;
const CODE_TTL_MS = 10 * MINUTE_MS;
/** A random code can repeat an old row's hash. Each attempt draws a new code. */
const MAX_CODE_ATTEMPTS = 5;

export interface DevicePairingServiceDeps {
  pool: DbPool;
  audit: AuditLogger;
  /** Keys the HMAC of each code. The same secret as the magic-link code pepper. */
  codePepper: string;
  now?: () => Date;
  newId?: () => string;
  randomCode?: () => string;
  randomToken?: () => string;
}

export interface CreatePairingCodeInput {
  venueId: string;
  staffId: string;
  kind: PairingKind;
  name: string;
}

export interface IssuedPairingCode {
  code: string;
  expiresAt: Date;
}

export interface PairedDevice {
  id: string;
  name: string;
  kind: PairingKind;
}

export type PairResult =
  { ok: true; device: PairedDevice; token: string } | { ok: false; reason: 'code_expired' };

export interface DevicePairingService {
  createCode(input: CreatePairingCodeInput): Promise<IssuedPairingCode>;
  /** Redeems a code once. Unknown, expired and used codes all give code_expired. */
  pair(code: string): Promise<PairResult>;
}

/**
 * Pairing for console tablets and staff phones. A staff member creates a six-digit
 * code; the device redeems it once and receives a token whose hash is stored on its
 * device row. Codes and tokens are never stored in clear.
 */
export function createDevicePairingService(deps: DevicePairingServiceDeps): DevicePairingService {
  const { pool, audit, codePepper } = deps;
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomCode =
    deps.randomCode ?? ((): string => randomInt(0, 1_000_000).toString().padStart(6, '0'));
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));

  function hashCode(code: string): Buffer {
    return createHmac('sha256', codePepper).update(code, 'utf8').digest();
  }

  async function redeem(conn: Db, codeHash: Buffer, at: Date): Promise<PairResult> {
    const record = await consumePairingCode(conn, codeHash, at);
    if (record === null) {
      return { ok: false, reason: 'code_expired' };
    }

    const deviceId = newId();
    const token = randomToken();
    await insertPairedDevice(conn, {
      id: deviceId,
      venueId: record.venueId,
      name: record.name,
      kind: record.kind,
      tokenHash: hashDeviceToken(token),
      pairedBy: record.createdBy,
      at,
    });
    await audit.record(
      {
        type: 'device.paired',
        deviceId,
        venueId: record.venueId,
        pairedBy: record.createdBy,
        kind: record.kind,
      },
      conn,
    );
    return { ok: true, device: { id: deviceId, name: record.name, kind: record.kind }, token };
  }

  return {
    async createCode(input) {
      const at = now();
      const expiresAt = new Date(at.getTime() + CODE_TTL_MS);
      for (let attempt = 0; attempt < MAX_CODE_ATTEMPTS; attempt += 1) {
        const code = randomCode();
        const stored = await insertPairingCode(pool, {
          id: newId(),
          venueId: input.venueId,
          codeHash: hashCode(code),
          kind: input.kind,
          name: input.name,
          createdBy: input.staffId,
          createdAt: at,
          expiresAt,
        });
        if (stored) {
          return { code, expiresAt };
        }
      }
      throw new Error('pairing code space exhausted');
    },

    pair(code) {
      const at = now();
      return withTransaction(pool, (conn) => redeem(conn, hashCode(code), at));
    },
  };
}
