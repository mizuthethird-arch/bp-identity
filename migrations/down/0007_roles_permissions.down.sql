-- Reverses 0007_roles_permissions.sql. Run by hand or by `pnpm migrate down`, never at startup.
ALTER TABLE role_permissions DROP FOREIGN KEY fk_role_permissions_permission;
ALTER TABLE roles DROP INDEX uq_identity_roles_venue_key;
ALTER TABLE roles
  DROP COLUMN is_system,
  DROP COLUMN `key`,
  DROP COLUMN venue_id;
DROP TABLE IF EXISTS permissions;
