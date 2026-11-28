-- Migration 0011 — soft delete for staff members.
-- Depends on 0001_identity_schema.sql. Reversible: see migrations/down/0011_staff_soft_delete.down.sql.
-- A removed person keeps their row and audit trail. Rows with deleted_at set are hidden from lists.

ALTER TABLE staff_members
  ADD COLUMN deleted_at DATETIME(3) NULL;
