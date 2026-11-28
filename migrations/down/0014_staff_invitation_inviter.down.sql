-- Reverses 0014_staff_invitation_inviter.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- The record of who sent each invitation is lost.
ALTER TABLE staff_invitations DROP COLUMN invited_by;
