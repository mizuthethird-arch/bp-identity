-- Migration 0012 — six-digit pairing codes that bind a console tablet or staff phone to a venue.
-- Depends on 0001_identity_schema.sql and 0002_staff_sessions.sql. Reversible: see migrations/down/0012_device_pairing_codes.down.sql.
-- Stores only the HMAC-SHA-256 of each code. The code is shown once, on the screen that created it.

CREATE TABLE IF NOT EXISTS device_pairing_codes (
  id          CHAR(36)     NOT NULL,
  venue_id    CHAR(36)     NOT NULL,
  code_hash   BINARY(32)   NOT NULL,
  kind        ENUM('console_tablet','staff_phone') NOT NULL,
  name        VARCHAR(80)  NOT NULL,
  created_by  CHAR(36)     NOT NULL,
  expires_at  DATETIME(3)  NOT NULL,
  used_at     DATETIME(3)  NULL,
  created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_device_pairing_codes_hash (code_hash),
  KEY idx_identity_device_pairing_codes_creator (created_by, used_at),
  CONSTRAINT fk_device_pairing_codes_staff FOREIGN KEY (created_by) REFERENCES staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The device list filters by venue and sorts by creation time. Revoking a device finds its sessions by device.
ALTER TABLE devices
  ADD KEY idx_identity_devices_venue (venue_id, created_at);

ALTER TABLE sessions
  ADD KEY idx_identity_sessions_device (device_id);
