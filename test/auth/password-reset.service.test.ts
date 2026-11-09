import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import type { AuditLogger } from '../../src/audit/audit-logger.js';
import type { Mailer } from '../../src/mail/mailer.js';
import type { UserRecord } from '../../src/auth/repositories/user.repository.js';
import { createPasswordResetService } from '../../src/auth/password-reset.service.js';
import {
  findPasswordReset,
  markPasswordResetUsed,
  hasActiveStaffMembership,
} from '../../src/auth/repositories/password-reset.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
} from '../../src/auth/repositories/user.repository.js';
import {
  findActiveStaffByUserId,
  type StaffRecord,
} from '../../src/auth/repositories/staff.repository.js';
import { countRequestsForSubject } from '../../src/auth/repositories/auth-attempt.repository.js';

// Race paths: the row changes between the first read and the locked read inside the
// transaction. Repositories are replaced so each step can be scripted.

vi.mock('../../src/auth/repositories/password-reset.repository.js', () => ({
  findPasswordReset: vi.fn(),
  hasActiveStaffMembership: vi.fn(),
  insertPasswordReset: vi.fn(),
  invalidateOpenResets: vi.fn(),
  invalidateOpenMagicLinks: vi.fn(),
  markPasswordResetUsed: vi.fn(),
  revokeUserRefreshTokens: vi.fn(),
  revokeUserSessions: vi.fn(),
  setPasswordHash: vi.fn(),
}));

vi.mock('../../src/auth/repositories/user.repository.js', () => ({
  findUserById: vi.fn(),
  findActiveUserByEmail: vi.fn(),
}));

vi.mock('../../src/auth/repositories/auth-attempt.repository.js', () => ({
  recordAuthAttempt: vi.fn(),
  countRequestsForSubject: vi.fn(),
  countRequestsFromIp: vi.fn(),
}));

vi.mock('../../src/auth/repositories/staff.repository.js', () => ({
  findActiveStaffByUserId: vi.fn(),
}));

const TOKEN = 'a'.repeat(43);

function fakeDeps(): {
  pool: DbPool;
  mailer: Mailer;
  audit: AuditLogger;
  send: ReturnType<typeof vi.fn>;
  record: ReturnType<typeof vi.fn>;
} {
  const conn = {
    beginTransaction: vi.fn().mockResolvedValue(undefined),
    commit: vi.fn().mockResolvedValue(undefined),
    rollback: vi.fn().mockResolvedValue(undefined),
    release: vi.fn(),
  };
  const pool = { getConnection: vi.fn().mockResolvedValue(conn) } as unknown as DbPool;
  const send = vi.fn().mockResolvedValue(undefined);
  const record = vi.fn();
  return { pool, mailer: { send }, audit: { record }, send, record };
}

describe('password reset service, when the row changes between the read and the lock', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(findUserById).mockResolvedValue({
      id: 'u1',
      email: 'owner@example.com',
    } as unknown as UserRecord);
    vi.mocked(hasActiveStaffMembership).mockResolvedValue(true);
    vi.mocked(markPasswordResetUsed).mockResolvedValue(undefined);
  });

  it('answers invalid_link when the locked row has disappeared', async () => {
    vi.mocked(findPasswordReset)
      .mockResolvedValueOnce({ id: 'r1', userId: 'u1', isOpen: true })
      .mockResolvedValueOnce(null);
    const { pool, mailer, audit, send, record } = fakeDeps();
    const service = createPasswordResetService({ pool, mailer, panelUrl: 'http://panel', audit });

    const result = await service.reset({
      token: TOKEN,
      newPassword: 'Brand-New-Pass#2',
      ipHash: null,
      locale: 'es',
    });

    expect(result).toEqual({ ok: false, reason: 'invalid_link' });
    expect(send).not.toHaveBeenCalled();
    expect(record).not.toHaveBeenCalled();
  });

  it('answers link_expired when the row was used or expired before the lock', async () => {
    vi.mocked(findPasswordReset)
      .mockResolvedValueOnce({ id: 'r1', userId: 'u1', isOpen: true })
      .mockResolvedValueOnce({ id: 'r1', userId: 'u1', isOpen: false });
    const { pool, mailer, audit, send } = fakeDeps();
    const service = createPasswordResetService({ pool, mailer, panelUrl: 'http://panel', audit });

    const result = await service.reset({
      token: TOKEN,
      newPassword: 'Brand-New-Pass#2',
      ipHash: null,
      locale: 'es',
    });

    expect(result).toEqual({ ok: false, reason: 'link_expired' });
    expect(markPasswordResetUsed).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
  });

  it('answers invalid_link when the account of the token no longer exists', async () => {
    vi.mocked(findPasswordReset).mockResolvedValueOnce({ id: 'r1', userId: 'u1', isOpen: true });
    vi.mocked(findUserById).mockResolvedValueOnce(null);
    const { pool, mailer, audit } = fakeDeps();
    const service = createPasswordResetService({ pool, mailer, panelUrl: 'http://panel', audit });

    const result = await service.reset({
      token: TOKEN,
      newPassword: 'Brand-New-Pass#2',
      ipHash: null,
      locale: 'es',
    });

    expect(result).toEqual({ ok: false, reason: 'invalid_link' });
  });
});

describe('password reset service, forgot without a client IP', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('still counts the email and sends the link', async () => {
    vi.mocked(countRequestsForSubject).mockResolvedValueOnce(0);
    vi.mocked(findActiveUserByEmail).mockResolvedValueOnce({
      id: 'u1',
      email: 'owner@example.com',
    } as unknown as UserRecord);
    vi.mocked(findActiveStaffByUserId).mockResolvedValueOnce({
      id: 's1',
    } as unknown as StaffRecord);
    const { pool, mailer, audit, send } = fakeDeps();
    const service = createPasswordResetService({ pool, mailer, panelUrl: 'http://panel', audit });

    const outcome = await service.forgot({
      email: 'owner@example.com',
      ipHash: null,
      locale: 'es',
    });

    expect(outcome).toBe('sent');
    expect(send).toHaveBeenCalledOnce();
  });
});
