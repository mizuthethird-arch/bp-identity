import argon2 from 'argon2';
import { createOutbox } from '@barpraza/service-kit';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { Mailer } from '../mail/mailer.js';
import type { MailLocale } from '../mail/templates/layout.js';
import { renderStaffInvitation } from '../mail/templates/staff-invitation.js';
import { checkPasswordPolicy, type PasswordProblem } from './password-policy.js';
import { checkNewPin, type PinProblem } from './pin-policy.js';
import { setPasswordHash } from './repositories/password-reset.repository.js';
import {
  activateStaffMember,
  findStaffInvitation,
  findInvitationDetails,
  findStaffMemberOfVenue,
  insertInactiveStaffMember,
  insertInvitedUser,
  insertStaffInvitation,
  invalidateOpenInvitations,
  markStaffInvitationUsed,
  renameInvitedPerson,
  type InvitationDetails,
  updateInactiveStaffMember,
} from './repositories/staff-invitation.repository.js';
import { findRoleOfVenue } from './repositories/role-admin.repository.js';
import { ROLE_OWNER } from './permissions.js';
import { setStaffPinHash } from './repositories/staff-pin.repository.js';
import { findStaffById, type StaffRecord } from './repositories/staff.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
  type UserRecord,
} from './repositories/user.repository.js';

const HOUR_MS = 60 * 60 * 1000;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

export interface StaffInvitationServiceDeps {
  pool: DbPool;
  mailer: Mailer;
  /** Base URL of the staff panel, without a trailing slash. */
  panelUrl: string;
  audit: AuditLogger;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string;
  /** Blueprint default 48 hours. */
  invitationTtlMs?: number;
}

export interface InviteInput {
  venueId: string;
  invitedBy: string;
  actorRoleKey: string;
  displayName: string;
  email: string;
  roleId: string;
  locale: MailLocale;
}

export type InviteResult =
  | { ok: true; staffId: string; expiresAt: Date }
  | { ok: false; reason: 'role_not_found' | 'already_staff' | 'forbidden' };

export interface AcceptInput {
  token: string;
  password: string;
  pin: string;
  displayName?: string | undefined;
}

export type AcceptResult =
  | { ok: true; user: UserRecord; staff: StaffRecord }
  | { ok: false; reason: 'invalid_link' | 'link_expired' }
  | { ok: false; reason: 'weak_password'; problems: PasswordProblem[] }
  | { ok: false; reason: 'weak_pin'; problems: PinProblem[] };

export interface StaffInvitationService {
  invite(input: InviteInput): Promise<InviteResult>;
  details(token: string): Promise<InvitationDetails | null>;
  accept(input: AcceptInput): Promise<AcceptResult>;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Staff invitation by a one-time link. The person is created inactive and becomes active
 * only when they accept and choose a password and a PIN. Only the SHA-256 of the token is stored.
 */
export function createStaffInvitationService(
  deps: StaffInvitationServiceDeps,
): StaffInvitationService {
  const { pool, mailer, audit } = deps;
  const panelUrl = deps.panelUrl.replace(/\/$/, '');
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));
  const ttlMs = deps.invitationTtlMs ?? 48 * HOUR_MS;

  async function invite(input: InviteInput): Promise<InviteResult> {
    const role = await findRoleOfVenue(pool, input.venueId, input.roleId);
    if (!role) return { ok: false, reason: 'role_not_found' };
    if (role.key === ROLE_OWNER && input.actorRoleKey !== ROLE_OWNER) {
      return { ok: false, reason: 'forbidden' };
    }

    const at = now();
    const email = input.email.trim().toLowerCase();
    const token = randomToken();
    const expiresAt = new Date(at.getTime() + ttlMs);

    const user = await findActiveUserByEmail(pool, email);
    const staffId = await withTransaction(pool, async (conn) => {
      const userId = user?.id ?? newId();
      if (!user) {
        await insertInvitedUser(conn, {
          id: userId,
          email,
          displayName: input.displayName,
          locale: input.locale,
        });
      }

      const member = await findStaffMemberOfVenue(conn, input.venueId, userId);
      if (member?.isActive === true) return null;
      const memberId = member?.id ?? newId();
      if (member) {
        await updateInactiveStaffMember(conn, memberId, input.roleId, input.displayName);
        await invalidateOpenInvitations(conn, memberId, at);
      } else {
        await insertInactiveStaffMember(conn, {
          id: memberId,
          venueId: input.venueId,
          userId,
          roleId: input.roleId,
          displayName: input.displayName,
        });
      }

      await insertStaffInvitation(conn, {
        id: newId(),
        staffId: memberId,
        tokenHash: sha256(token),
        expiresAt,
        invitedBy: input.invitedBy,
        at,
      });
      await createOutbox({ producer: 'identity', venueId: input.venueId }).enqueue(
        conn,
        'staff.invited',
        {
          staff_id: memberId,
          venue_id: input.venueId,
          email,
          expires_at: expiresAt.toISOString(),
        },
      );
      await audit.record(
        {
          type: 'staff.invited',
          staffId: memberId,
          venueId: input.venueId,
          invitedBy: input.invitedBy,
        },
        conn,
      );
      return memberId;
    });
    if (staffId === null) return { ok: false, reason: 'already_staff' };

    const mail = renderStaffInvitation(input.locale, `${panelUrl}/auth/invite#token=${token}`);
    await mailer.send({
      to: email,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
      attachments: mail.attachments,
    });
    return { ok: true, staffId, expiresAt };
  }

  async function accept(input: AcceptInput): Promise<AcceptResult> {
    const at = now();
    if (!TOKEN_SHAPE.test(input.token)) return { ok: false, reason: 'invalid_link' };

    const tokenHash = sha256(input.token);
    const found = await findStaffInvitation(pool, tokenHash, at);
    if (!found) return { ok: false, reason: 'invalid_link' };
    if (!found.isOpen) return { ok: false, reason: 'link_expired' };

    const user = await findUserById(pool, found.userId);
    if (!user) return { ok: false, reason: 'invalid_link' };
    const passwordProblems = checkPasswordPolicy(input.password, user.email);
    if (passwordProblems.length > 0) {
      return { ok: false, reason: 'weak_password', problems: passwordProblems };
    }
    const pinProblems = checkNewPin(input.pin, false);
    if (pinProblems.length > 0) return { ok: false, reason: 'weak_pin', problems: pinProblems };

    const passwordHash = await argon2.hash(input.password);
    const pinHash = Buffer.from(await argon2.hash(input.pin), 'utf8');
    const outcome = await withTransaction(pool, async (conn) => {
      const locked = await findStaffInvitation(conn, tokenHash, at, true);
      if (!locked) return 'invalid_link';
      if (!locked.isOpen) return 'link_expired';

      await setPasswordHash(conn, user.id, passwordHash, at);
      await setStaffPinHash(conn, found.staffId, pinHash, at, found.staffId);
      await activateStaffMember(conn, found.staffId);
      if (input.displayName !== undefined) {
        await renameInvitedPerson(conn, found.staffId, user.id, input.displayName);
      }
      await markStaffInvitationUsed(conn, locked.id, at);
      await audit.record(
        {
          type: 'staff.activated',
          staffId: found.staffId,
          userId: user.id,
          venueId: found.venueId,
        },
        conn,
      );
      return 'ok';
    });
    if (outcome !== 'ok') return { ok: false, reason: outcome };

    const staff = await findStaffById(pool, found.staffId);
    if (!staff) return { ok: false, reason: 'invalid_link' };
    return { ok: true, user, staff };
  }

  async function details(token: string): Promise<InvitationDetails | null> {
    if (!TOKEN_SHAPE.test(token)) return null;
    return findInvitationDetails(pool, sha256(token), now());
  }

  return { invite, details, accept };
}
