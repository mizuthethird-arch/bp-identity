-- Reverses 0011_staff_soft_delete.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Removed staff members come back as inactive rows. Their deleted_at times are lost.
ALTER TABLE staff_members DROP COLUMN deleted_at;
