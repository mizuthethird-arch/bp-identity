-- Migration 0003 — remembered devices: token state kept beside identity_devices.
-- Depends on 0002_staff_sessions.sql. Forward-only. Re-running is safe: MODIFY COLUMN
-- restates the same definition and the table uses IF NOT EXISTS.
-- Token values are never stored: only SHA-256 hashes live here.

-- ── device kinds: add the kinds the blueprint needs; existing values are kept ──
ALTER TABLE identity_devices
  MODIFY kind ENUM('bar_tablet','staff_phone','panel_browser','console_tablet','owner_desktop','display_screen','print_bridge') NOT NULL;

-- ── remembered-device token state (one row per device) ───────────────────────
CREATE TABLE IF NOT EXISTS identity_device_tokens (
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
  CONSTRAINT fk_device_tokens_device FOREIGN KEY (device_id) REFERENCES identity_devices (id),
  CONSTRAINT fk_device_tokens_staff FOREIGN KEY (remembered_staff_id) REFERENCES identity_staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
