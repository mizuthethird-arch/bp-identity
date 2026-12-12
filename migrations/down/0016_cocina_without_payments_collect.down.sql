-- Reverses 0016_cocina_without_payments_collect.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Gives payments.collect back to the default Cocina role, only when that role exists.
INSERT IGNORE INTO role_permissions (role_id, permission_key)
SELECT id, 'payments.collect'
  FROM roles
 WHERE id = '44444444-4444-4444-4444-444444444444';
