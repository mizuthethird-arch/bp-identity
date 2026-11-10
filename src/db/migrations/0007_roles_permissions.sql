-- Migration 0007 — role keys, the permission catalog, and the role-permission foreign key.
-- Depends on 0001_identity_schema.sql and 0002_staff_sessions.sql. Reversible: see
-- migrations/down/0007_roles_permissions.down.sql. Reviewed before running outside tests.
-- Role keys follow the blueprint: owner | floor | kitchen. The display name stays in name.

CREATE TABLE IF NOT EXISTS identity_permissions (
  `key`        VARCHAR(48)  NOT NULL,
  label        VARCHAR(120) NOT NULL,
  grp          VARCHAR(24)  NOT NULL,
  owner_locked TINYINT(1)   NOT NULL DEFAULT 1,
  from_design  TINYINT(1)   NOT NULL DEFAULT 0,
  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE identity_roles
  ADD COLUMN venue_id  CHAR(36)   NULL AFTER id,
  ADD COLUMN `key`     VARCHAR(32) NULL AFTER venue_id,
  ADD COLUMN is_system TINYINT(1) NOT NULL DEFAULT 0 AFTER name;

UPDATE identity_roles
   SET venue_id = (SELECT id FROM venue_venues ORDER BY id LIMIT 1)
 WHERE venue_id IS NULL;

UPDATE identity_roles
   SET `key` = 'owner', name = 'Encargado', is_system = 1
 WHERE name = 'encargado';

ALTER TABLE identity_roles
  MODIFY venue_id CHAR(36)   NOT NULL,
  MODIFY `key`    VARCHAR(32) NOT NULL,
  ADD UNIQUE KEY uq_identity_roles_venue_key (venue_id, `key`),
  ADD CONSTRAINT fk_identity_roles_venue FOREIGN KEY (venue_id) REFERENCES venue_venues (id);

ALTER TABLE identity_role_permissions
  ADD CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission) REFERENCES identity_permissions (`key`);
