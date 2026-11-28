-- Reverses 0009_align_identity_schema.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Every row comes back: device_tokens is rebuilt from devices before the devices columns go.

DROP VIEW IF EXISTS magic_links_with_codes;

-- ── devices: device_tokens comes back exactly as 0003 defines it ─────────────
CREATE TABLE device_tokens (
  device_id             CHAR(36)     NOT NULL,
  token_hash            BINARY(32)   NOT NULL,
  prev_token_hash       BINARY(32)   NULL,
  prev_valid_until      DATETIME(3)  NULL,
  expires_at            DATETIME(3)  NOT NULL,
  remember_expires_at   DATETIME(3)  NOT NULL,
  remembered_staff_id   CHAR(36)     NULL,
  pin_failed_count      SMALLINT     NOT NULL DEFAULT 0,
  pin_locked_until      DATETIME(3)  NULL,
  created_at            DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at            DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (device_id),
  UNIQUE KEY uq_identity_device_tokens_hash (token_hash),
  KEY idx_identity_device_tokens_prev (prev_token_hash),
  KEY idx_identity_device_tokens_staff (remembered_staff_id),
  CONSTRAINT fk_device_tokens_device FOREIGN KEY (device_id) REFERENCES devices (id),
  CONSTRAINT fk_device_tokens_staff FOREIGN KEY (remembered_staff_id) REFERENCES staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO device_tokens
  (device_id, token_hash, prev_token_hash, prev_valid_until, expires_at, remember_expires_at,
   remembered_staff_id, pin_failed_count, pin_locked_until, created_at)
SELECT id, token_hash, prev_token_hash, prev_valid_until, expires_at, remember_expires_at,
       remembered_staff_id, pin_failed_count, pin_locked_until, created_at
  FROM devices
 WHERE token_hash IS NOT NULL AND expires_at IS NOT NULL AND remember_expires_at IS NOT NULL;

-- 0002 never wrote devices.token_hash, so it goes back to NULL once the token state is copied out.
UPDATE devices SET token_hash = NULL;

ALTER TABLE devices DROP FOREIGN KEY fk_devices_remembered_staff;

ALTER TABLE devices
  DROP INDEX idx_identity_devices_staff,
  DROP INDEX idx_identity_devices_prev,
  DROP INDEX uq_identity_devices_token_hash;

ALTER TABLE devices
  DROP COLUMN remembered_staff_id,
  DROP COLUMN remember_expires_at,
  DROP COLUMN prev_valid_until,
  DROP COLUMN prev_token_hash,
  DROP COLUMN pin_locked_until,
  DROP COLUMN pin_failed_count,
  DROP COLUMN paired_by,
  DROP COLUMN expires_at;

-- ── role permissions ─────────────────────────────────────────────────────────
ALTER TABLE role_permissions DROP FOREIGN KEY fk_role_permissions_permission;

ALTER TABLE role_permissions
  DROP COLUMN granted_by,
  DROP COLUMN granted_at;

ALTER TABLE role_permissions
  RENAME COLUMN permission_key TO permission;

ALTER TABLE role_permissions
  ADD CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission) REFERENCES permissions (`key`);

-- ── auth attempts ────────────────────────────────────────────────────────────
ALTER TABLE auth_attempts
  RENAME COLUMN subject_hash TO subject_key;

ALTER TABLE auth_attempts
  DROP COLUMN success,
  DROP COLUMN method,
  DROP COLUMN device_id,
  DROP COLUMN venue_id;

-- ── refresh tokens ───────────────────────────────────────────────────────────
ALTER TABLE refresh_tokens
  DROP COLUMN created_at,
  DROP COLUMN device_id;

-- ── staff PINs ───────────────────────────────────────────────────────────────
ALTER TABLE staff_pins
  DROP COLUMN set_by,
  DROP COLUMN set_at;

ALTER TABLE staff_pins
  RENAME COLUMN failed_count TO failed_attempts;
