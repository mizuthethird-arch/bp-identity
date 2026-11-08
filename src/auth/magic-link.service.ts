import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import type { Mailer } from '../mail/mailer.js';
import { renderStaffMagicLink, type MailLocale } from '../mail/templates/staff-magic-link.js';
import {
  recordAuthAttempt,
  countRequestsForSubject,
  countRequestsFromIp,
} from './repositories/auth-attempt.repository.js';
import {
  consumeMagicLink,
  findMagicLinkByHash,
  insertMagicLink,
  invalidateOpenLinks,
} from './repositories/magic-link.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
  markLastLogin,
} from './repositories/user.repository.js';
import { findActiveStaffByUserId, markStaffAccess } from './repositories/staff.repository.js';
import type { SessionService } from './session.service.js';
import type { DeviceTokenService } from './device-token.service.js';

const MINUTE_MS = 60 * 1000;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

export interface MagicLinkServiceDeps {
  pool: DbPool;
  mailer: Mailer;
  /** Base URL of the staff panel, without a trailing slash. */
  panelUrl: string;
  sessions: SessionService;
  devices: DeviceTokenService;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string;
  /** Blueprint default 15 minutes. */
  linkTtlMs?: number;
  /** Blueprint default 3 requests per email per window. */
  maxPerEmail?: number;
  /** Blueprint default 10 requests per IP per window. */
  maxPerIp?: number;
  /** Blueprint default 15 minutes. */
  windowMs?: number;
}

export type MagicLinkRequestOutcome = 'sent' | 'not_sent' | 'rate_limited';

export interface MagicLinkRequestInput {
  email: string;
  ipHash: Buffer | null;
  locale: MailLocale;
  rememberDevice: boolean;
}

export interface MagicLinkVerifyInput {
  token: string;
  ipHash: Buffer | null;
  userAgent: string | null;
  /** The raw bp_dev value the request carried, or null. */
  existingDeviceToken: string | null;
}

export interface MagicLinkSignIn {
  user: { id: string; email: string; displayName: string };
  staff: { id: string; venueId: string; roleName: string };
  sessionId: string;
  /** Set only when this sign-in linked the session to a remembered device. */
  deviceId: string | null;
  /** Raw remembered-device token, present only when the link asked to remember the device. */
  deviceToken?: string | undefined;
}

export type MagicLinkVerifyResult =
  | { ok: true; signIn: MagicLinkSignIn }
  | { ok: false; reason: 'invalid_link' | 'link_expired' | 'no_panel_access' };

export interface MagicLinkService {
  request(input: MagicLinkRequestInput): Promise<MagicLinkRequestOutcome>;
  verify(input: MagicLinkVerifyInput): Promise<MagicLinkVerifyResult>;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Staff sign-in by one-time email link. The token exists in the email and in the
 * URL fragment only; the database keeps its SHA-256. Attempts are counted in
 * identity_auth_attempts with kind 'magic_link'.
 */
export function createMagicLinkService(deps: MagicLinkServiceDeps): MagicLinkService {
  const { pool, mailer, sessions, devices } = deps;
  const panelUrl = deps.panelUrl.replace(/\/$/, '');
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));
  const linkTtlMs = deps.linkTtlMs ?? 15 * MINUTE_MS;
  const maxPerEmail = deps.maxPerEmail ?? 3;
  const maxPerIp = deps.maxPerIp ?? 10;
  const windowMs = deps.windowMs ?? 15 * MINUTE_MS;

  async function recordAttempt(
    subjectKey: string | null,
    ipHash: Buffer | null,
    outcome: string,
    at: Date,
  ): Promise<void> {
    await recordAuthAttempt(pool, { kind: 'magic_link', subjectKey, ipHash, outcome, at });
  }

  async function request(input: MagicLinkRequestInput): Promise<MagicLinkRequestOutcome> {
    const at = now();
    const since = new Date(at.getTime() - windowMs);
    const email = input.email.trim().toLowerCase();
    // Counted for every address, known or not, so the limit reveals nothing about accounts.
    const subjectKey = sha256(email).toString('hex');

    const perEmail = await countRequestsForSubject(
      pool,
      'magic_link',
      'requested',
      subjectKey,
      since,
    );
    const perIp =
      input.ipHash === null
        ? 0
        : await countRequestsFromIp(pool, 'magic_link', 'requested', input.ipHash, since);
    if (perEmail >= maxPerEmail || perIp >= maxPerIp) {
      await recordAttempt(subjectKey, input.ipHash, 'rate_limited', at);
      return 'rate_limited';
    }
    await recordAttempt(subjectKey, input.ipHash, 'requested', at);

    const user = await findActiveUserByEmail(pool, email);
    if (!user) return 'not_sent';
    const staff = await findActiveStaffByUserId(pool, user.id);
    if (!staff) return 'not_sent';

    await invalidateOpenLinks(pool, user.id, at);
    const token = randomToken();
    await insertMagicLink(pool, {
      id: newId(),
      userId: user.id,
      tokenHash: sha256(token),
      rememberDevice: input.rememberDevice,
      expiresAt: new Date(at.getTime() + linkTtlMs),
      ipHash: input.ipHash,
      at,
    });

    const mail = renderStaffMagicLink(input.locale, `${panelUrl}/auth/magic#token=${token}`);
    await mailer.send({ to: user.email, subject: mail.subject, text: mail.text, html: mail.html });
    return 'sent';
  }

  async function verify(input: MagicLinkVerifyInput): Promise<MagicLinkVerifyResult> {
    const at = now();
    const fail = async (
      outcome: string,
      reason: 'invalid_link' | 'link_expired' | 'no_panel_access',
    ): Promise<MagicLinkVerifyResult> => {
      await recordAttempt(null, input.ipHash, outcome, at);
      return { ok: false, reason };
    };

    if (!TOKEN_SHAPE.test(input.token)) return fail('invalid', 'invalid_link');
    const link = await findMagicLinkByHash(pool, sha256(input.token));
    if (!link) return fail('invalid', 'invalid_link');
    if (link.usedAt !== null || link.expiresAt <= at) return fail('expired', 'link_expired');

    // Access is checked before the link is spent, so a person without access
    // keeps an unused link and gets the same answer on every try.
    const user = await findUserById(pool, link.userId);
    const staff =
      user === null || user.isLocked ? null : await findActiveStaffByUserId(pool, user.id);
    if (user === null || staff === null) return fail('no_access', 'no_panel_access');

    if (!(await consumeMagicLink(pool, link.id, at))) return fail('expired', 'link_expired');

    const created = await sessions.create({
      userId: user.id,
      staffId: staff.id,
      ipHash: input.ipHash,
      userAgent: input.userAgent,
      authMethod: 'magic_link',
    });

    // A successful link proves the person, like a password sign-in, so it clears a PIN lock.
    if (input.existingDeviceToken !== null) {
      await devices.clearPinLock(input.existingDeviceToken, staff.id);
    }

    let deviceId: string | null = null;
    let deviceToken: string | undefined;
    if (link.rememberDevice) {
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
    await recordAttempt(null, input.ipHash, 'ok', at);

    return {
      ok: true,
      signIn: {
        user: { id: user.id, email: user.email, displayName: user.displayName },
        staff: { id: staff.id, venueId: staff.venueId, roleName: staff.roleName },
        sessionId: created.sessionId,
        deviceId,
        deviceToken,
      },
    };
  }

  return { request, verify };
}
