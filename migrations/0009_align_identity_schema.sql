-- Migration 0009 — align the identity schema with the blueprint.
-- Depends on 0008_outbox_inbox.sql. Reversible: see migrations/down/0009_align_identity_schema.down.sql.
-- Renamed columns keep their rows. device_tokens folds into devices, one row per device.

-- ── staff PINs: counter name, and when and by whom the PIN was set ───────────
ALTER TABLE staff_pins
  RENAME COLUMN failed_attempts TO failed_count;

ALTER TABLE staff_pins
  ADD COLUMN set_at  DATETIME(3) NULL,
  ADD COLUMN set_by  CHAR(36)    NULL;

-- updated_at is assigned to itself so its ON UPDATE clause does not move it.
UPDATE staff_pins
   SET set_at = updated_at, updated_at = updated_at;

-- ── refresh tokens: the device of the session and the issue time as created_at ─
ALTER TABLE refresh_tokens
  ADD COLUMN device_id  CHAR(36)    NULL,
  ADD COLUMN created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3);

UPDATE refresh_tokens rt
  JOIN sessions s ON s.id = rt.session_id
   SET rt.device_id = s.device_id;

UPDATE refresh_tokens
   SET created_at = issued_at;

-- ── auth attempts: who and where, and whether the attempt succeeded ──────────
ALTER TABLE auth_attempts
  ADD COLUMN venue_id   CHAR(36)    NULL,
  ADD COLUMN device_id  CHAR(36)    NULL,
  ADD COLUMN method     VARCHAR(16) NULL,
  ADD COLUMN success    TINYINT(1)  NOT NULL DEFAULT 0;

ALTER TABLE auth_attempts
  RENAME COLUMN subject_key TO subject_hash;

UPDATE auth_attempts
   SET success = 1
 WHERE outcome = 'success';

-- ── role permissions: key name, and who granted what when ────────────────────
ALTER TABLE role_permissions DROP FOREIGN KEY fk_role_permissions_permission;

ALTER TABLE role_permissions
  RENAME COLUMN permission TO permission_key;

ALTER TABLE role_permissions
  ADD COLUMN granted_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  ADD COLUMN granted_by  CHAR(36)    NULL;

ALTER TABLE role_permissions
  ADD CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission_key) REFERENCES permissions (`key`);

-- ── devices: the remembered-device token state moves onto the device row ─────
ALTER TABLE devices
  ADD COLUMN expires_at           DATETIME(3) NULL,
  ADD COLUMN paired_by            CHAR(36)    NULL,
  ADD COLUMN pin_failed_count     SMALLINT    NOT NULL DEFAULT 0,
  ADD COLUMN pin_locked_until     DATETIME(3) NULL,
  ADD COLUMN prev_token_hash      BINARY(32)  NULL,
  ADD COLUMN prev_valid_until     DATETIME(3) NULL,
  ADD COLUMN remember_expires_at  DATETIME(3) NULL,
  ADD COLUMN remembered_staff_id  CHAR(36)    NULL;

UPDATE devices d
  JOIN device_tokens t ON t.device_id = d.id
   SET d.token_hash           = t.token_hash,
       d.prev_token_hash      = t.prev_token_hash,
       d.prev_valid_until     = t.prev_valid_until,
       d.expires_at           = t.expires_at,
       d.remember_expires_at  = t.remember_expires_at,
       d.remembered_staff_id  = t.remembered_staff_id,
       d.pin_failed_count     = t.pin_failed_count,
       d.pin_locked_until     = t.pin_locked_until;

ALTER TABLE devices
  ADD UNIQUE KEY uq_identity_devices_token_hash (token_hash),
  ADD KEY idx_identity_devices_prev (prev_token_hash),
  ADD KEY idx_identity_devices_staff (remembered_staff_id);

ALTER TABLE devices
  ADD CONSTRAINT fk_devices_remembered_staff FOREIGN KEY (remembered_staff_id) REFERENCES staff_members (id);

DROP TABLE device_tokens;

-- ── magic links with their code row, for readers that want both in one query ─
CREATE OR REPLACE VIEW magic_links_with_codes AS
SELECT ml.*, mlc.code_hash, mlc.code_attempts
  FROM magic_links ml
  LEFT JOIN magic_link_codes mlc ON mlc.magic_link_id = ml.id;
