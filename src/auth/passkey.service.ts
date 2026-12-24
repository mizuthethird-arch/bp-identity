import { randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { createOutbox } from '@barpraza/service-kit';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import {
  openStaffSession,
  toLoginStaff,
  toLoginUser,
  type LoginContext,
  type LoginStaff,
  type LoginUser,
} from './login.service.js';
import type { FactorOwner, MfaService } from './mfa.service.js';
import { lockFactors } from './repositories/mfa.repository.js';
import {
  deletePasskey,
  findPasskey,
  insertChallenge,
  insertPasskey,
  listPasskeys,
  markPasskeyUsed,
  useChallenge,
  type PasskeyRecord,
} from './repositories/passkey.repository.js';
import { findActiveStaffByUserId, type StaffRecord } from './repositories/staff.repository.js';
import { findUserById } from './repositories/user.repository.js';
import type { SessionService } from './session.service.js';

const NAME = 'Bar Praza';
const CHALLENGE_LIFE_MS = 5 * 60 * 1000;

export type RegisterResult =
  | { ok: true; passkey: PasskeyRecord; recoveryCodes: string[] | null }
  | { ok: false; reason: 'invalid_passkey' | 'passkey_taken' | 'already_enabled' };

/** How a change treats a person who must have a second factor. */
export interface RegisterRules {
  /** The first factor also brings the recovery codes. */
  required: boolean;
  /** Refused once the person has any factor. */
  firstOnly?: boolean;
}

export type PasskeySignInResult =
  | { ok: true; sessionId: string; user: LoginUser; staff: LoginStaff }
  | { ok: false; reason: 'invalid_passkey' | 'no_panel_access' };

export interface PasskeyService {
  list(userId: string): Promise<PasskeyRecord[]>;
  creationOptions(userId: string, email: string): Promise<PublicKeyCredentialCreationOptionsJSON>;
  register(
    owner: FactorOwner,
    label: string,
    response: unknown,
    rules: RegisterRules,
  ): Promise<RegisterResult>;
  /** With required the last factor stays. */
  remove(
    owner: FactorOwner,
    id: string,
    required: boolean,
  ): Promise<'removed' | 'not_found' | 'last_factor'>;
  signInOptions(): Promise<PublicKeyCredentialRequestOptionsJSON>;
  signIn(response: AuthenticationResponseJSON, context: LoginContext): Promise<PasskeySignInResult>;
}

export interface PasskeyDeps {
  pool: DbPool;
  sessions: SessionService;
  audit: AuditLogger;
  mfa: Pick<MfaService, 'issueRecoveryCodes'>;
  /** The panel address. Its host is the relying party id. */
  panelUrl: string;
  now?: () => Date;
}

/** Null when the browser sent something that does not verify. The library throws on malformed input. */
async function verified<T>(check: () => Promise<T>): Promise<T | null> {
  try {
    return await check();
  } catch {
    return null;
  }
}

/** Passkeys of staff: registration behind a session, and sign-in without a password. */
export function createPasskeyService(deps: PasskeyDeps): PasskeyService {
  const { pool, audit } = deps;
  const { origin, hostname } = new URL(deps.panelUrl);
  const now = deps.now ?? ((): Date => new Date());

  async function rememberChallenge(challenge: string, userId: string | null): Promise<void> {
    const at = now();
    await insertChallenge(pool, challenge, userId, new Date(at.getTime() + CHALLENGE_LIFE_MS), at);
  }

  async function publishSignedIn(staff: StaffRecord): Promise<void> {
    await withTransaction(pool, (conn) =>
      createOutbox({ producer: 'identity', venueId: staff.venueId }).enqueue(
        conn,
        'staff.signed_in',
        { staff_id: staff.id, device_id: null, method: 'passkey', surface: 'panel' },
      ),
    );
  }

  return {
    list: (userId) => listPasskeys(pool, userId),

    async creationOptions(userId, email) {
      const existing = await listPasskeys(pool, userId);
      const options = await generateRegistrationOptions({
        rpName: NAME,
        rpID: hostname,
        userName: email,
        userID: new Uint8Array(Buffer.from(userId)),
        timeout: CHALLENGE_LIFE_MS,
        excludeCredentials: existing.map(({ credentialId }) => ({ id: credentialId })),
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      });
      await rememberChallenge(options.challenge, userId);
      return options;
    },

    async register(owner, label, response, { required, firstOnly = false }) {
      const result = await verified(() =>
        verifyRegistrationResponse({
          response: response as RegistrationResponseJSON,
          expectedChallenge: (challenge) => useChallenge(pool, challenge, owner.userId, now()),
          expectedOrigin: origin,
          expectedRPID: hostname,
          requireUserVerification: true,
        }),
      );
      if (result?.verified !== true) return { ok: false, reason: 'invalid_passkey' };

      const { credential } = result.registrationInfo;
      const passkey: PasskeyRecord = {
        id: randomUUID(),
        userId: owner.userId,
        credentialId: credential.id,
        publicKey: Buffer.from(credential.publicKey),
        counter: credential.counter,
        label,
        createdAt: now(),
        lastUsedAt: null,
      };
      return withTransaction(pool, async (conn): Promise<RegisterResult> => {
        const { totpEnabled, passkeys } = await lockFactors(conn, owner.userId);
        const isFirst = !totpEnabled && passkeys === 0;
        if (firstOnly && !isFirst) return { ok: false, reason: 'already_enabled' };
        if (!(await insertPasskey(conn, passkey))) return { ok: false, reason: 'passkey_taken' };
        await audit.record({ type: 'passkey.added', ...owner, passkeyId: passkey.id }, conn);
        const recoveryCodes =
          required && isFirst ? await deps.mfa.issueRecoveryCodes(conn, owner.userId) : null;
        return { ok: true, passkey, recoveryCodes };
      });
    },

    remove: (owner, id, required) =>
      withTransaction(pool, async (conn) => {
        const { totpEnabled } = await lockFactors(conn, owner.userId);
        const existing = await listPasskeys(conn, owner.userId);
        if (!existing.some((passkey) => passkey.id === id)) return 'not_found';
        if (required && !totpEnabled && existing.length === 1) return 'last_factor';
        await deletePasskey(conn, owner.userId, id);
        await audit.record({ type: 'passkey.removed', ...owner, passkeyId: id }, conn);
        return 'removed';
      }),

    async signInOptions() {
      const options = await generateAuthenticationOptions({
        rpID: hostname,
        timeout: CHALLENGE_LIFE_MS,
        userVerification: 'required',
      });
      await rememberChallenge(options.challenge, null);
      return options;
    },

    async signIn(answer, context) {
      const passkey = await findPasskey(pool, answer.id);
      if (passkey === null) return { ok: false, reason: 'invalid_passkey' };

      const result = await verified(() =>
        verifyAuthenticationResponse({
          response: answer,
          expectedChallenge: (challenge) => useChallenge(pool, challenge, null, now()),
          expectedOrigin: origin,
          expectedRPID: hostname,
          credential: {
            id: passkey.credentialId,
            publicKey: new Uint8Array(passkey.publicKey),
            counter: passkey.counter,
          },
          requireUserVerification: true,
        }),
      );
      const user = await findUserById(pool, passkey.userId);
      if (result?.verified !== true || user === null || user.isLocked) {
        return { ok: false, reason: 'invalid_passkey' };
      }
      const staff = await findActiveStaffByUserId(pool, user.id);
      if (staff === null) return { ok: false, reason: 'no_panel_access' };

      await markPasskeyUsed(pool, passkey.id, result.authenticationInfo.newCounter, now());
      const sessionId = await openStaffSession(deps, user, staff, context, 'passkey');
      await publishSignedIn(staff);
      return { ok: true, sessionId, user: toLoginUser(user), staff: toLoginStaff(staff) };
    },
  };
}
