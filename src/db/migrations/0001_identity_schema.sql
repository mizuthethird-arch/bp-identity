-- Migration 0001 — identity schema
-- Reviewed and approved by NILA before running on dev / staging / production.
-- MySQL 8.4; forward-only.

-- ── venue dependency (minimal) ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS venue_venues (
  id           CHAR(36)     NOT NULL,
  name         VARCHAR(120) NOT NULL,
  created_at   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── roles ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS identity_roles (
  id           CHAR(36)     NOT NULL,
  name         VARCHAR(40)  NOT NULL,
  created_at   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_roles_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── users ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS identity_users (
  id                   CHAR(36)     NOT NULL,
  email                VARCHAR(254) NOT NULL COLLATE utf8mb4_unicode_ci,
  email_verified_at    DATETIME(3),
  password_hash        TEXT,
  display_name         VARCHAR(80)  NOT NULL,
  phone_e164           VARCHAR(20),
  kind                 ENUM('customer','staff') NOT NULL DEFAULT 'customer',
  locale               VARCHAR(5)   NOT NULL DEFAULT 'es',
  is_locked            TINYINT(1)   NOT NULL DEFAULT 0,
  last_login_at        DATETIME(3),
  created_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  deleted_at           DATETIME(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── staff members ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS identity_staff_members (
  id                   CHAR(36)     NOT NULL,
  venue_id             CHAR(36)     NOT NULL,
  user_id              CHAR(36),
  role_id              CHAR(36)     NOT NULL,
  display_name         VARCHAR(80)  NOT NULL,
  is_active            TINYINT(1)   NOT NULL DEFAULT 1,
  last_access_at       DATETIME(3),
  last_access_surface  VARCHAR(16),
  created_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_staff_venue_user (venue_id, user_id),
  CONSTRAINT fk_staff_venue  FOREIGN KEY (venue_id) REFERENCES venue_venues (id),
  CONSTRAINT fk_staff_user   FOREIGN KEY (user_id)  REFERENCES identity_users (id),
  CONSTRAINT fk_staff_role   FOREIGN KEY (role_id)  REFERENCES identity_roles (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── sessions ──────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS identity_sessions (
  id             CHAR(36)     NOT NULL,
  user_id        CHAR(36),
  staff_id       CHAR(36),
  device_id      CHAR(36),
  surface        VARCHAR(16)  NOT NULL,
  auth_method    VARCHAR(12)  NOT NULL,
  ip_hash        VARBINARY(32),
  user_agent     TEXT,
  created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen_at   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at     DATETIME(3)  NOT NULL,
  revoked_at     DATETIME(3),
  PRIMARY KEY (id),
  KEY idx_sessions_user_id  (user_id),
  KEY idx_sessions_staff_id (staff_id),
  KEY idx_sessions_expires  (expires_at),
  CONSTRAINT fk_session_user  FOREIGN KEY (user_id)  REFERENCES identity_users (id),
  CONSTRAINT fk_session_staff FOREIGN KEY (staff_id) REFERENCES identity_staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
