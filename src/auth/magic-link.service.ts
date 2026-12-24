import {
  createHash,
  createHmac,
  randomBytes,
  randomInt,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import type { Mailer, MailLocale } from '../mail/mailer.js';
import {
  recordAuthAttempt,
  lastAttemptAt,
  countRequestsFromIp,
  countSubjectAttempts,
} from './repositories/auth-attempt.repository.js';
import {
  consumeMagicLink,
  findLatestLinkForUser,
  findMagicLinkByHash,
  findRecentLinkCodes,
  incrementCodeAttempts,
  insertMagicLink,
  insertMagicLinkCode,
  invalidateOpenLinks,
  releaseMagicLink,
} from './repositories/magic-link.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
  markLastLogin,
  type UserRecord,
} from './repositories/user.repository.js';
import {
  findActiveStaffByUserId,
  markStaffAccess,
  type StaffRecord,
} from './repositories/staff.repository.js';
import type { OwedFactor, OwnerFactorService } from './owner-factor.js';
import type { SessionService } from './session.service.js';
import type { DeviceTokenService } from './device-token.service.js';
import { secondsBetween } from './rate-limited.js';

const MINUTE_MS = 60 * 1000;
const SECOND_MS = 1000;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const CODE_LINK_ATTEMPTS = 5;
const CODE_IP_ATTEMPTS = 20;

export interface MagicLinkServiceDeps {
  pool: DbPool;
  mailer: Mailer;
  /** Secret that keys the code hash. Never logged or returned. */
  codePepper: string;
  sessions: SessionService;
  devices: DeviceTokenService;
  ownerFactor: Pick<OwnerFactorService, 'owed'>;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string;
  /** Blueprint default 15 minutes. */
  linkTtlMs?: number;
  /** Minimum wait between two requests for the same email. Default 30 seconds. */
  emailCooldownMs?: number;
  /** Blueprint default 10 requests per IP per window. */
  maxPerIp?: number;
  /** Blueprint default 15 minutes. */
  windowMs?: number;
}

export type MagicLinkRequestOutcome =
  'sent' | 'not_sent' | { readonly outcome: 'rate_limited'; readonly retryAfterSeconds: number };

export interface MagicLinkRequestInput {
  email: string;
  ipHash: Buffer | null;
  locale: MailLocale;
  rememberDevice: boolean;
}

export interface MagicLinkSignInInput {
  ipHash: Buffer | null;
  userAgent: string | null;
  /** The raw bp_dev value the request carried, or null. */
  existingDeviceToken: string | null;
}

export interface MagicLinkSignIn {
  user: { id: string; email: string; displayName: string };
  staff: { id: string; venueId: string; roleKey: string };
  sessionId: string;
  /** Set only when this sign-in linked the session to a remembered device. */
  deviceId: string | null;
  /** Raw remembered-device token, present only when the link asked to remember the device. */
  deviceToken?: string | undefined;
}

export type MagicLinkFailure =
  'invalid_link' | 'invalid_code' | 'link_expired' | 'no_panel_access' | 'rate_limited';

export type MagicLinkVerifyResult =
  | { ok: true; signIn: MagicLinkSignIn }
  | { ok: false; reason: Exclude<MagicLinkFailure, 'rate_limited'>; attemptsLeft?: number }
  | { ok: false; reason: 'rate_limited'; retryAfterSeconds: number }
  | { ok: false; reason: 'second_factor_required'; owed: OwedFactor; rememberDevice: boolean };

export interface MagicLinkCodeInput extends MagicLinkSignInInput {
  /** The address the code was sent to. Normalised like a request. */
  email: string;
  /** Exactly six digits, spaces already removed. */
  code: string;
}

export interface MagicLinkService {
  request(input: MagicLinkRequestInput): Promise<MagicLinkRequestOutcome>;
  verify(token: string, input: MagicLinkSignInInput): Promise<MagicLinkVerifyResult>;
  verifyCode(input: MagicLinkCodeInput): Promise<MagicLinkVerifyResult>;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function normaliseEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * Staff sign-in by one-time six-digit code sent by email. The database keeps a keyed
 * HMAC of the code and a SHA-256 of the link token. No email carries the link token
 * any more, so only the code signs people in. Attempts are counted in
 * auth_attempts with kind 'magic_link'.
 */
export function createMagicLinkService(deps: MagicLinkServiceDeps): MagicLinkService {
  const { pool, mailer, sessions, devices } = deps;
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));
  const linkTtlMs = deps.linkTtlMs ?? 15 * MINUTE_MS;
  const emailCooldownMs = deps.emailCooldownMs ?? 30 * SECOND_MS;
  const maxPerIp = deps.maxPerIp ?? 10;
  const windowMs = deps.windowMs ?? 15 * MINUTE_MS;

  function codeHash(code: string): Buffer {
    return createHmac('sha256', deps.codePepper).update(code, 'utf8').digest();
  }

  function randomCode(): string {
    return randomInt(0, 1_000_000).toString().padStart(6, '0');
  }

  async function recordAttempt(
    subjectKey: string | null,
    ipHash: Buffer | null,
    outcome: string,
    at: Date,
  ): Promise<void> {
    await recordAuthAttempt(pool, { kind: 'magic_link', subjectKey, ipHash, outcome, at });
  }

  /**
   * Runs once the link or code has been spent. There is no database transaction across
   * these writes, so a failure undoes what was done: the session is revoked and the link
   * is released again, and the same code still works on the next try.
   */
  async function completeSignIn(
    linkId: string,
    user: UserRecord,
    staff: StaffRecord,
    rememberDevice: boolean,
    input: MagicLinkSignInInput,
    at: Date,
  ): Promise<MagicLinkSignIn> {
    let sessionId: string | null = null;
    try {
      const created = await sessions.create({
        userId: user.id,
        staffId: staff.id,
        ipHash: input.ipHash,
        userAgent: input.userAgent,
        authMethod: 'magic_link',
      });
      sessionId = created.sessionId;

      // A successful link or code proves the person, like a password sign-in, so it clears a PIN lock.
      if (input.existingDeviceToken !== null) {
        await devices.clearPinLock(input.existingDeviceToken, staff.id);
      }

      let deviceId: string | null = null;
      let deviceToken: string | undefined;
      if (rememberDevice) {
        const remembered = await devices.remember({
          venueId: staff.venueId,
          staffId: staff.id,
          sessionId: created.sessionId,
          existingToken: input.existingDeviceToken,
        });
        deviceId = remembered.deviceId;
        deviceToken = remembered.token;
      }

      await markLastLogin(pool, user.id, at);
      await markStaffAccess(pool, staff.id, at, 'panel');

      return {
        user: { id: user.id, email: user.email, displayName: user.displayName },
        staff: { id: staff.id, venueId: staff.venueId, roleKey: staff.roleKey },
        sessionId: created.sessionId,
        deviceId,
        deviceToken,
      };
    } catch (error) {
      if (sessionId !== null) {
        await sessions.revoke(sessionId);
      }
      await releaseMagicLink(pool, linkId);
      throw error;
    }
  }

  /** Shared finish of the link and the code: a session, or the second step the person still owes. */
  async function finish(
    link: { id: string; rememberDevice: boolean },
    user: UserRecord,
    staff: StaffRecord,
    input: MagicLinkSignInInput,
    at: Date,
  ): Promise<MagicLinkVerifyResult> {
    const { rememberDevice } = link;
    const owed = await deps.ownerFactor.owed(user.id, staff);
    if (owed !== null) return { ok: false, reason: 'second_factor_required', owed, rememberDevice };
    const signIn = await completeSignIn(link.id, user, staff, rememberDevice, input, at);
    return { ok: true, signIn };
  }

  async function request(input: MagicLinkRequestInput): Promise<MagicLinkRequestOutcome> {
    const at = now();
    const since = new Date(at.getTime() - windowMs);
    const email = normaliseEmail(input.email);
    // Counted for every address, known or not, so the limit reveals nothing about accounts.
    const subjectKey = sha256(email).toString('hex');

    const lastRequestAt = await lastAttemptAt(pool, 'magic_link', 'requested', subjectKey);
    const perIp =
      input.ipHash === null
        ? 0
        : await countRequestsFromIp(pool, 'magic_link', 'requested', input.ipHash, since);
    // The cooldown runs for emailCooldownMs after the last request for this email.
    const cooldownEndsAt =
      lastRequestAt === null ? at : new Date(lastRequestAt.getTime() + emailCooldownMs);
    const cooling = cooldownEndsAt.getTime() > at.getTime();
    if (cooling || perIp >= maxPerIp) {
      await recordAttempt(subjectKey, input.ipHash, 'rate_limited', at);
      // The per-IP limit is a sliding window, so its whole length is the upper bound. The
      // cooldown ends at a known time.
      const retryAfterSeconds =
        perIp >= maxPerIp ? Math.ceil(windowMs / 1000) : secondsBetween(at, cooldownEndsAt);
      return { outcome: 'rate_limited', retryAfterSeconds };
    }
    await recordAttempt(subjectKey, input.ipHash, 'requested', at);

    const user = await findActiveUserByEmail(pool, email);
    if (!user) return 'not_sent';
    const staff = await findActiveStaffByUserId(pool, user.id);
    if (!staff) return 'not_sent';

    await invalidateOpenLinks(pool, user.id, at);
    const token = randomToken();
    const linkId = newId();
    await insertMagicLink(pool, {
      id: linkId,
      userId: user.id,
      tokenHash: sha256(token),
      rememberDevice: input.rememberDevice,
      expiresAt: new Date(at.getTime() + linkTtlMs),
      ipHash: input.ipHash,
      at,
    });
    const code = randomCode();
    await insertMagicLinkCode(pool, { magicLinkId: linkId, codeHash: codeHash(code), at });

    await mailer.send({
      template: 'staff_magic_link',
      to: user.email,
      locale: input.locale,
      variables: { code },
    });
    return 'sent';
  }

  async function verify(
    token: string,
    input: MagicLinkSignInInput,
  ): Promise<MagicLinkVerifyResult> {
    const at = now();
    const fail = async (
      outcome: string,
      reason: 'invalid_link' | 'link_expired' | 'no_panel_access',
    ): Promise<MagicLinkVerifyResult> => {
      await recordAttempt(null, input.ipHash, outcome, at);
      return { ok: false, reason };
    };

    if (!TOKEN_SHAPE.test(token)) return fail('invalid', 'invalid_link');
    const link = await findMagicLinkByHash(pool, sha256(token));
    if (!link) return fail('invalid', 'invalid_link');
    if (link.usedAt !== null || link.expiresAt <= at) return fail('expired', 'link_expired');

    // Access is checked before the link is spent, so a person without access
    // keeps an unused link and gets the same answer on every try.
    const user = await findUserById(pool, link.userId);
    const staff =
      user === null || user.isLocked ? null : await findActiveStaffByUserId(pool, user.id);
    if (user === null || staff === null) return fail('no_access', 'no_panel_access');

    if (!(await consumeMagicLink(pool, link.id, at))) return fail('expired', 'link_expired');

    const result = await finish(link, user, staff, input, at);
    await recordAttempt(null, input.ipHash, 'ok', at);
    return result;
  }

  async function verifyCode(input: MagicLinkCodeInput): Promise<MagicLinkVerifyResult> {
    const at = now();
    const since = new Date(at.getTime() - windowMs);
    const email = normaliseEmail(input.email);
    const subjectKey = sha256(email).toString('hex');

    const ipFailures =
      input.ipHash === null
        ? 0
        : await countRequestsFromIp(pool, 'magic_link', 'code_wrong', input.ipHash, since);
    if (ipFailures >= CODE_IP_ATTEMPTS) {
      await recordAttempt(subjectKey, input.ipHash, 'rate_limited', at);
      return { ok: false, reason: 'rate_limited', retryAfterSeconds: Math.ceil(windowMs / 1000) };
    }

    // Every wrong answer looks the same from outside: unknown email, no link, or a
    // mismatch. A wrong answer never reveals which one happened.
    const wrong = async (attemptsLeft: number): Promise<MagicLinkVerifyResult> => {
      await recordAttempt(subjectKey, input.ipHash, 'code_wrong', at);
      return { ok: false, reason: 'invalid_code', attemptsLeft };
    };

    // An address with no link counts its wrong codes like a real link does, restarting at
    // each request, so the countdown and the final 410 do not tell the two cases apart.
    const withoutLink = async (): Promise<MagicLinkVerifyResult> => {
      const lastRequestAt = await lastAttemptAt(pool, 'magic_link', 'requested', subjectKey);
      const from = lastRequestAt !== null && lastRequestAt > since ? lastRequestAt : since;
      const attempts =
        1 + (await countSubjectAttempts(pool, 'magic_link', 'code_wrong', subjectKey, from));
      if (attempts >= CODE_LINK_ATTEMPTS) {
        await recordAttempt(subjectKey, input.ipHash, 'code_wrong', at);
        return { ok: false, reason: 'link_expired' };
      }
      return wrong(CODE_LINK_ATTEMPTS - attempts);
    };

    const user = await findActiveUserByEmail(pool, email);
    if (!user) return withoutLink();
    const link = await findLatestLinkForUser(pool, user.id);
    if (!link) return withoutLink();

    if (link.usedAt !== null || link.expiresAt <= at || link.codeAttempts >= CODE_LINK_ATTEMPTS) {
      await recordAttempt(subjectKey, input.ipHash, 'expired', at);
      return { ok: false, reason: 'link_expired' };
    }

    const staff = user.isLocked ? null : await findActiveStaffByUserId(pool, user.id);
    if (staff === null) {
      await recordAttempt(subjectKey, input.ipHash, 'no_access', at);
      return { ok: false, reason: 'no_panel_access' };
    }

    // Both sides are fixed-length HMAC digests, so timingSafeEqual never throws here.
    if (timingSafeEqual(codeHash(input.code), link.codeHash)) {
      if (!(await consumeMagicLink(pool, link.id, at))) {
        await recordAttempt(subjectKey, input.ipHash, 'expired', at);
        return { ok: false, reason: 'link_expired' };
      }
      const result = await finish(link, user, staff, input, at);
      await recordAttempt(subjectKey, input.ipHash, 'ok', at);
      return result;
    }

    // A code from an earlier request, now replaced, answers 410 and does not count as a wrong try.
    const earlier = await findRecentLinkCodes(pool, user.id);
    if (earlier.some((hash) => timingSafeEqual(codeHash(input.code), hash))) {
      await recordAttempt(subjectKey, input.ipHash, 'expired', at);
      return { ok: false, reason: 'link_expired' };
    }

    const attempts = await incrementCodeAttempts(pool, link.id);
    if (attempts >= CODE_LINK_ATTEMPTS) {
      // The fifth wrong code spends the link as well, so the next answer is 410.
      await invalidateOpenLinks(pool, user.id, at);
      await recordAttempt(subjectKey, input.ipHash, 'code_wrong', at);
      return { ok: false, reason: 'link_expired' };
    }
    return wrong(CODE_LINK_ATTEMPTS - attempts);
  }

  return { request, verify, verifyCode };
}
