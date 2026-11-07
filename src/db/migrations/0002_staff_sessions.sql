-- Migration 0002 — staff sessions, refresh token families, devices, auth attempts
-- Depends on 0001_identity_schema.sql. Forward-only. Reviewed before running outside tests.
-- Role permissions are created empty here. Seeding is a separate reviewed step.

-- ── refresh tokens (opaque, stored as SHA-256 hash, rotated per family) ──────
CREATE TABLE IF NOT EXISTS identity_refresh_tokens (
  id            CHAR(36)     NOT NULL,
  session_id    CHAR(36)     NOT NULL,
  family_id     CHAR(36)     NOT NULL,
  token_hash    BINARY(32)   NOT NULL,
  issued_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at    DATETIME(3)  NOT NULL,
  used_at       DATETIME(3)  NULL,
  revoked_at    DATETIME(3)  NULL,
  replaced_by   CHAR(36)     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_refresh_tokens_hash (token_hash),
  KEY idx_identity_refresh_tokens_family (family_id),
  KEY idx_identity_refresh_tokens_session (session_id),
  CONSTRAINT fk_refresh_tokens_session FOREIGN KEY (session_id) REFERENCES identity_sessions (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── devices (bar tablets, staff phones, panel browsers) ──────────────────────
CREATE TABLE IF NOT EXISTS identity_devices (
  id            CHAR(36)     NOT NULL,
  venue_id      CHAR(36)     NOT NULL,
  name          VARCHAR(80)  NULL,
  kind          ENUM('bar_tablet','staff_phone','panel_browser') NOT NULL,
  token_hash    BINARY(32)   NULL,
  created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  revoked_at    DATETIME(3)  NULL,
  last_seen_at  DATETIME(3)  NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_devices_venue FOREIGN KEY (venue_id) REFERENCES venue_venues (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── auth attempts (rate limiting and lockout evidence) ───────────────────────
-- subject_key holds a hashed email or staff id, never a raw email.
CREATE TABLE IF NOT EXISTS identity_auth_attempts (
  id            CHAR(36)     NOT NULL,
  kind          VARCHAR(16)  NOT NULL,
  subject_key   VARCHAR(190) NULL,
  ip_hash       VARBINARY(32) NULL,
  outcome       VARCHAR(24)  NOT NULL,
  created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_identity_auth_attempts_subject (subject_key, created_at),
  KEY idx_identity_auth_attempts_ip (ip_hash, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── role permissions (structure only, no seed rows) ──────────────────────────
CREATE TABLE IF NOT EXISTS identity_role_permissions (
  role_id       CHAR(36)     NOT NULL,
  permission    VARCHAR(60)  NOT NULL,
  PRIMARY KEY (role_id, permission),
  CONSTRAINT fk_role_permissions_role FOREIGN KEY (role_id) REFERENCES identity_roles (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── staff PINs (hash only, lockout counters) ─────────────────────────────────
CREATE TABLE IF NOT EXISTS identity_staff_pins (
  staff_id          CHAR(36)     NOT NULL,
  pin_hash          VARBINARY(255) NOT NULL,
  failed_attempts   INT          NOT NULL DEFAULT 0,
  locked_until      DATETIME(3)  NULL,
  updated_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (staff_id),
  CONSTRAINT fk_staff_pins_staff FOREIGN KEY (staff_id) REFERENCES identity_staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
