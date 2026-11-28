import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

export interface NewStaffInvitation {
  id: string;
  staffId: string;
  tokenHash: Buffer;
  expiresAt: Date;
  invitedBy: string;
  at: Date;
}

export interface StaffInvitationRecord {
  id: string;
  staffId: string;
  userId: string;
  venueId: string;
  /** Computed in SQL: unused and not yet expired at the moment of the query. */
  isOpen: boolean;
}

export interface InvitedStaffMember {
  id: string;
  isActive: boolean;
}

interface InvitationRow extends RowDataPacket {
  id: string;
  staff_id: string;
  user_id: string;
  venue_id: string;
  is_open: number;
}

interface MemberRow extends RowDataPacket {
  id: string;
  is_active: number;
}

export async function insertStaffInvitation(db: Db, invitation: NewStaffInvitation): Promise<void> {
  await db.execute(
    `INSERT INTO staff_invitations (id, staff_id, token_hash, expires_at, invited_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [
      invitation.id,
      invitation.staffId,
      invitation.tokenHash,
      invitation.expiresAt,
      invitation.invitedBy,
      invitation.at,
    ],
  );
}

/** Marks every unused invitation of a staff member as used, so earlier links stop working. */
export async function invalidateOpenInvitations(db: Db, staffId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE staff_invitations SET used_at = ?
      WHERE staff_id = ? AND used_at IS NULL`,
    [at, staffId],
  );
}

/**
 * Finds an invitation by its token hash and reports in SQL whether it is still open. Pass
 * `forUpdate` inside a transaction to lock the row until it commits.
 */
export async function findStaffInvitation(
  db: Db,
  tokenHash: Buffer,
  at: Date,
  forUpdate = false,
): Promise<StaffInvitationRecord | null> {
  const [rows] = await db.query<InvitationRow[]>(
    `SELECT i.id, i.staff_id, sm.user_id, sm.venue_id,
            (i.used_at IS NULL AND i.expires_at > ?) AS is_open
       FROM staff_invitations i
       JOIN staff_members sm ON sm.id = i.staff_id
      WHERE i.token_hash = ?${forUpdate ? ' FOR UPDATE' : ''}`,
    [at, tokenHash],
  );
  const row = rows[0];
  return row
    ? {
        id: row.id,
        staffId: row.staff_id,
        userId: row.user_id,
        venueId: row.venue_id,
        isOpen: row.is_open === 1,
      }
    : null;
}

export interface InvitationDetails {
  state: 'open' | 'expired' | 'used';
  displayName: string;
  email: string;
  roleName: string;
  invitedByName: string | null;
  sentAt: Date;
  expiresAt: Date;
}

interface DetailsRow extends RowDataPacket {
  used: number;
  expired: number;
  display_name: string;
  email: string;
  role_name: string;
  invited_by_name: string | null;
  created_at: Date;
  expires_at: Date;
}

/** Reads what the invitation page shows. The token hash is the only way in. */
export async function findInvitationDetails(
  db: Db,
  tokenHash: Buffer,
  at: Date,
): Promise<InvitationDetails | null> {
  const [rows] = await db.query<DetailsRow[]>(
    `SELECT (i.used_at IS NOT NULL) AS used, (i.expires_at <= ?) AS expired,
            sm.display_name, u.email, r.name AS role_name, inviter.display_name AS invited_by_name,
            i.created_at, i.expires_at
       FROM staff_invitations i
       JOIN staff_members sm ON sm.id = i.staff_id
       JOIN users u ON u.id = sm.user_id
       JOIN roles r ON r.id = sm.role_id
       LEFT JOIN staff_members inviter ON inviter.id = i.invited_by
      WHERE i.token_hash = ?`,
    [at, tokenHash],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    state: row.used === 1 ? 'used' : row.expired === 1 ? 'expired' : 'open',
    displayName: row.display_name,
    email: row.email,
    roleName: row.role_name,
    invitedByName: row.invited_by_name,
    sentAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export async function markStaffInvitationUsed(db: Db, id: string, at: Date): Promise<void> {
  await db.execute(`UPDATE staff_invitations SET used_at = ? WHERE id = ?`, [at, id]);
}

export async function findStaffMemberOfVenue(
  db: Db,
  venueId: string,
  userId: string,
): Promise<InvitedStaffMember | null> {
  const [rows] = await db.query<MemberRow[]>(
    `SELECT id, is_active FROM staff_members WHERE venue_id = ? AND user_id = ? LIMIT 1`,
    [venueId, userId],
  );
  const row = rows[0];
  return row ? { id: row.id, isActive: row.is_active === 1 } : null;
}

export async function insertInvitedUser(
  db: Db,
  user: { id: string; email: string; displayName: string; locale: string },
): Promise<void> {
  await db.execute(
    `INSERT INTO users (id, email, display_name, kind, locale)
     VALUES (?, ?, ?, 'staff', ?)`,
    [user.id, user.email, user.displayName, user.locale],
  );
}

export async function insertInactiveStaffMember(
  db: Db,
  member: { id: string; venueId: string; userId: string; roleId: string; displayName: string },
): Promise<void> {
  await db.execute(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, ?, 0)`,
    [member.id, member.venueId, member.userId, member.roleId, member.displayName],
  );
}

export async function updateInactiveStaffMember(
  db: Db,
  staffId: string,
  roleId: string,
  displayName: string,
): Promise<void> {
  await db.execute(
    `UPDATE staff_members SET role_id = ?, display_name = ?, deleted_at = NULL WHERE id = ?`,
    [roleId, displayName, staffId],
  );
}

export async function activateStaffMember(db: Db, staffId: string): Promise<void> {
  await db.execute(`UPDATE staff_members SET is_active = 1 WHERE id = ?`, [staffId]);
}

/** Replaces the name of a person who accepts an invitation, on the person and on the account. */
export async function renameInvitedPerson(
  db: Db,
  staffId: string,
  userId: string,
  displayName: string,
): Promise<void> {
  await db.execute(`UPDATE staff_members SET display_name = ? WHERE id = ?`, [
    displayName,
    staffId,
  ]);
  await db.execute(`UPDATE users SET display_name = ? WHERE id = ?`, [displayName, userId]);
}
