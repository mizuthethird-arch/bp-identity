-- Migration 0016 — the default Cocina role no longer holds payments.collect, like the seed.
-- Depends on 0007_roles_permissions.sql and 0009_align_identity_schema.sql. Reversible: see migrations/down/0016_cocina_without_payments_collect.down.sql.

DELETE FROM role_permissions
 WHERE role_id = '44444444-4444-4444-4444-444444444444'
   AND permission_key = 'payments.collect';
