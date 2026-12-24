-- Migration 0020 — Owners sign in again, now with a second factor.
-- Depends on 0001_identity_schema.sql. The down script changes nothing: see migrations/down/0020_owner_second_factor.down.sql.

UPDATE sessions s
  JOIN staff_members m ON m.id = s.staff_id
  JOIN roles r ON r.id = m.role_id
   SET s.revoked_at = CURRENT_TIMESTAMP(3)
 WHERE r.key = 'owner' AND s.revoked_at IS NULL;
