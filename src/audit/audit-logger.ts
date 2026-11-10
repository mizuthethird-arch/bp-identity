import type { AppLogger } from '../logger.js';

export type AuditEvent =
  | { type: 'login.succeeded'; userId: string; staffId: string; sessionId: string }
  | { type: 'login.failed'; reason: 'invalid_credentials' | 'account_locked'; userId?: string }
  | { type: 'login.forbidden'; reason: 'no_staff_access'; userId: string }
  | { type: 'login.rate_limited' }
  | { type: 'session.revoked'; sessionId: string; userId: string }
  | { type: 'session.rejected'; reason: 'invalid_token' | 'revoked' | 'expired' }
  | { type: 'password.reset'; userId: string }
  | { type: 'pin.self_reset'; staffId: string; userId: string }
  | { type: 'venue.pause'; staffId: string; duration: string }
  | { type: 'venue.resume'; staffId: string };

export interface AuditLogger {
  record(event: AuditEvent): void;
}

type AuditDetails = Record<string, string>;

interface AuditEntry {
  level: 'info' | 'warn';
  details: AuditDetails;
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
    case 'session.rejected':
      return { level: 'warn', details: { reason: event.reason } };
    case 'password.reset':
      return { level: 'info', details: { userId: event.userId } };
    case 'venue.pause':
      return { level: 'info', details: { staffId: event.staffId, duration: event.duration } };
    case 'venue.resume':
      return { level: 'info', details: { staffId: event.staffId } };
    case 'pin.self_reset':
      return {
        level: 'info',
        details: { staffId: event.staffId, userId: event.userId },
      };
    default:
      throw new Error('Unknown audit event type');
  }
}

export function createAuditLogger(logger: AppLogger): AuditLogger {
  return {
    record(event: AuditEvent): void {
      const { level, details } = toEntry(event);
      const fields = { audit: true, event: event.type, ...details };
      if (level === 'warn') {
        logger.warn(fields, 'audit event');
      } else {
        logger.info(fields, 'audit event');
      }
    },
  };
}
