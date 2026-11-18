-- Reverses 0007_roles_permissions.sql. Run by hand or by `pnpm migrate down`, never at startup.
ALTER TABLE identity_role_permissions DROP FOREIGN KEY fk_role_permissions_permission;
ALTER TABLE identity_roles DROP FOREIGN KEY fk_identity_roles_venue;
ALTER TABLE identity_roles DROP INDEX uq_identity_roles_venue_key;
ALTER TABLE identity_roles
  DROP COLUMN is_system,
  DROP COLUMN `key`,
  DROP COLUMN venue_id;
DROP TABLE IF EXISTS identity_permissions;
