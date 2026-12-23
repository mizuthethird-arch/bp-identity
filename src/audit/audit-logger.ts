import { createOutbox } from '@barpraza/service-kit';
import type { PoolConnection } from 'mysql2/promise';
import type { AppLogger } from '../logger.js';
import type { Db } from '../db/transaction.js';
import { currentRequestScope } from './request-scope.js';

type MfaAuditType = 'mfa.enabled' | 'mfa.disabled' | 'mfa.recovery_codes_renewed';
type PasskeyAuditType = 'passkey.added' | 'passkey.removed';

export type AuditEvent =
  | {
      type: 'login.succeeded';
      userId: string;
      staffId: string;
      sessionId: string;
      venueId?: string;
    }
  | {
      type: 'login.failed';
      reason: 'invalid_credentials' | 'account_locked' | 'invalid_code';
      userId?: string;
    }
  | { type: 'login.forbidden'; reason: 'no_staff_access'; userId: string }
  | { type: 'login.rate_limited' }
  | { type: 'session.revoked'; sessionId: string; userId: string }
  | {
      type: 'session.switched';
      sessionId: string;
      userId: string;
      staffId: string;
      fromStaffId: string;
    }
  | { type: 'session.revoked_all'; userId: string; count: number }
  | { type: 'staff.invited'; staffId: string; venueId: string; invitedBy: string }
  | { type: 'staff.activated'; staffId: string; userId: string; venueId: string }
  | {
      type: 'staff.updated';
      staffId: string;
      venueId: string;
      updatedBy: string;
      changedFields: ReadonlyArray<string>;
    }
  | { type: 'staff.pin_set'; staffId: string; venueId: string; setBy: string }
  | { type: 'staff.removed'; staffId: string; venueId: string; removedBy: string }
  | {
      type: 'role.permissions_changed';
      roleId: string;
      venueId: string;
      changedBy: string;
      permissionKeys: ReadonlyArray<string>;
    }
  | { type: 'session.rejected'; reason: 'invalid_token' | 'revoked' | 'expired' }
  | { type: 'password.reset'; userId: string }
  | { type: 'pin.self_reset'; staffId: string; userId: string }
  | { type: MfaAuditType; staffId: string; userId: string }
  | { type: PasskeyAuditType; staffId: string; userId: string; passkeyId: string }
  | { type: 'device.paired'; deviceId: string; venueId: string; pairedBy: string; kind: string }
  | { type: 'device.revoked'; deviceId: string; venueId: string; revokedBy: string }
  | { type: 'venue.pause'; venueId: string; staffId: string; duration: string }
  | { type: 'venue.resume'; venueId: string; staffId: string };

/**
 * Writes one audit entry to the outbox. Pass the connection of the transaction that holds the change, so the
 * entry commits or rolls back with it. A failed insert rejects, and the caller's transaction
 * rolls back with it.
 */
export interface AuditLogger {
  record(event: AuditEvent, db: Db): Promise<void>;
}

type AuditDetails = Record<string, string>;

interface AuditEntry {
  level: 'info' | 'warn';
  details: AuditDetails;
}

/** Who acted, on what, and in which venue, for one event. Nulls where the event does not say. */
interface AuditRow {
  venueId: string | null;
  actorKind: 'user' | 'staff' | null;
  actorId: string | null;
  entity: string | null;
  entityId: string | null;
}

/**
 * Maps an event to its log level and an explicit allow-listed set of detail
 * fields. Raw event objects are never spread into the log call, so unexpected
 * properties (emails, passwords, IPs, cookies, ...) cannot leak.
 */
function toEntry(event: AuditEvent): AuditEntry {
  switch (event.type) {
    case 'login.succeeded':
      return {
        level: 'info',
        details: {
          userId: event.userId,
          staffId: event.staffId,
          sessionId: event.sessionId,
        },
      };
    case 'login.failed': {
      const details: AuditDetails = { reason: event.reason };
      if (event.userId !== undefined) {
        details.userId = event.userId;
      }
      return { level: 'warn', details };
    }
    case 'login.forbidden':
      return {
        level: 'warn',
        details: { reason: event.reason, userId: event.userId },
      };
    case 'login.rate_limited':
      return { level: 'warn', details: {} };
    case 'session.revoked':
      return {
        level: 'info',
        details: { sessionId: event.sessionId, userId: event.userId },
      };
    case 'session.switched':
      return {
        level: 'info',
        details: {
          sessionId: event.sessionId,
          userId: event.userId,
          staffId: event.staffId,
          fromStaffId: event.fromStaffId,
        },
      };
    case 'session.revoked_all':
      return { level: 'info', details: { userId: event.userId, count: String(event.count) } };
    case 'staff.invited':
      return {
        level: 'info',
        details: { staffId: event.staffId, venueId: event.venueId, invitedBy: event.invitedBy },
      };
    case 'staff.activated':
      return {
        level: 'info',
        details: { staffId: event.staffId, userId: event.userId, venueId: event.venueId },
      };
    case 'staff.updated':
      return {
        level: 'info',
        details: { staffId: event.staffId, changedFields: event.changedFields.join(',') },
      };
    case 'staff.pin_set':
      return { level: 'info', details: { staffId: event.staffId } };
    case 'staff.removed':
      return { level: 'info', details: { staffId: event.staffId } };
    case 'role.permissions_changed':
      return {
        level: 'info',
        details: { roleId: event.roleId, permissionKeys: event.permissionKeys.join(',') },
      };
    case 'session.rejected':
      return { level: 'warn', details: { reason: event.reason } };
    case 'password.reset':
      return { level: 'info', details: { userId: event.userId } };
    case 'venue.pause':
      return {
        level: 'info',
        details: { staffId: event.staffId, duration: event.duration },
      };
    case 'venue.resume':
      return { level: 'info', details: { staffId: event.staffId } };
    case 'pin.self_reset':
    case 'mfa.enabled':
    case 'mfa.disabled':
    case 'mfa.recovery_codes_renewed':
      return {
        level: 'info',
        details: { staffId: event.staffId, userId: event.userId },
      };
    case 'passkey.added':
    case 'passkey.removed':
      return {
        level: 'info',
        details: { staffId: event.staffId, userId: event.userId, passkeyId: event.passkeyId },
      };
    case 'device.paired':
      return { level: 'info', details: { deviceId: event.deviceId, kind: event.kind } };
    case 'device.revoked':
      return { level: 'info', details: { deviceId: event.deviceId } };
    default:
      throw new Error('Unknown audit event type');
  }
}

/** The actor, venue and entity columns for an event. */
function rowOf(event: AuditEvent): AuditRow {
  switch (event.type) {
    case 'login.succeeded':
      return {
        venueId: event.venueId ?? null,
        actorKind: 'staff',
        actorId: event.staffId,
        entity: 'session',
        entityId: event.sessionId,
      };
    case 'login.failed':
      return {
        venueId: null,
        actorKind: event.userId === undefined ? null : 'user',
        actorId: event.userId ?? null,
        entity: 'user',
        entityId: event.userId ?? null,
      };
    case 'login.forbidden':
      return {
        venueId: null,
        actorKind: 'user',
        actorId: event.userId,
        entity: 'user',
        entityId: event.userId,
      };
    case 'session.revoked':
      return {
        venueId: null,
        actorKind: 'user',
        actorId: event.userId,
        entity: 'session',
        entityId: event.sessionId,
      };
    case 'session.switched':
      return {
        venueId: null,
        actorKind: 'staff',
        actorId: event.staffId,
        entity: 'session',
        entityId: event.sessionId,
      };
    case 'session.revoked_all':
      return {
        venueId: null,
        actorKind: 'user',
        actorId: event.userId,
        entity: 'user',
        entityId: event.userId,
      };
    case 'staff.invited':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.invitedBy,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'staff.activated':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.staffId,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'staff.updated':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.updatedBy,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'staff.pin_set':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.setBy,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'staff.removed':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.removedBy,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'role.permissions_changed':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.changedBy,
        entity: 'role',
        entityId: event.roleId,
      };
    case 'password.reset':
      return {
        venueId: null,
        actorKind: 'user',
        actorId: event.userId,
        entity: 'user',
        entityId: event.userId,
      };
    case 'pin.self_reset':
    case 'mfa.enabled':
    case 'mfa.disabled':
    case 'mfa.recovery_codes_renewed':
    case 'passkey.added':
    case 'passkey.removed':
      return {
        venueId: null,
        actorKind: 'staff',
        actorId: event.staffId,
        entity: 'staff',
        entityId: event.staffId,
      };
    case 'venue.pause':
    case 'venue.resume':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.staffId,
        entity: 'venue',
        entityId: event.venueId,
      };
    case 'device.paired':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.pairedBy,
        entity: 'device',
        entityId: event.deviceId,
      };
    case 'device.revoked':
      return {
        venueId: event.venueId,
        actorKind: 'staff',
        actorId: event.revokedBy,
        entity: 'device',
        entityId: event.deviceId,
      };
    case 'login.rate_limited':
    case 'session.rejected':
      return { venueId: null, actorKind: null, actorId: null, entity: null, entityId: null };
    default:
      throw new Error('Unknown audit event type');
  }
}

/** Writes each audit event as an audit.entry message in the identity outbox; bp-ops stores it. Events without a venue use venueId. */
export function createAuditLogger(logger: AppLogger, venueId: string): AuditLogger {
  return {
    async record(event: AuditEvent, db: Db): Promise<void> {
      const { level, details } = toEntry(event);
      const row = rowOf(event);
      const scope = currentRequestScope();

      await createOutbox({ producer: 'identity', venueId: row.venueId ?? venueId }).enqueue(
        db as PoolConnection,
        'audit.entry',
        {
          actor_kind: row.actorKind,
          actor_id: row.actorId,
          action: event.type,
          entity: row.entity,
          entity_id: row.entityId,
          data: details,
          ip_hash: scope.ipHash?.toString('hex') ?? null,
          request_id: scope.requestId,
        },
      );

      // Logged only after the row is written, so a rolled-back change leaves no log line.
      const fields = { audit: true, event: event.type, ...details };
      if (level === 'warn') {
        logger.warn(fields, 'audit event');
      } else {
        logger.info(fields, 'audit event');
      }
    },
  };
}
