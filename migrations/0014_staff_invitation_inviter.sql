-- Migration 0014 — remember who sent each staff invitation.
-- Depends on 0010_staff_invitations.sql. Reversible: see migrations/down/0014_staff_invitation_inviter.down.sql.
-- invited_by is the staff member who sent the link. It is empty for invitations sent before this migration.

ALTER TABLE staff_invitations
  ADD COLUMN invited_by CHAR(36) NULL;
