-- Migration 0019 — TOTP authenticator, recovery codes and passkeys of staff.
-- Depends on 0001_identity_schema.sql. Reversible: see migrations/down/0019_second_factor.down.sql.
-- The TOTP secret is encrypted and the recovery codes are hashed, both with a key kept outside the database.

CREATE TABLE IF NOT EXISTS mfa_factors (
  user_id        CHAR(36)       NOT NULL,
  secret         VARBINARY(128) NOT NULL,
  confirmed_at   DATETIME(3)    NULL,
  last_used_step BIGINT         NOT NULL DEFAULT 0,
  created_at     DATETIME(3)    NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (user_id),
  CONSTRAINT fk_mfa_factors_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id   CHAR(36)    NOT NULL,
  code_hash BINARY(32)  NOT NULL,
  used_at   DATETIME(3) NULL,
  PRIMARY KEY (user_id, code_hash),
  CONSTRAINT fk_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS passkeys (
  id            CHAR(36)       NOT NULL,
  user_id       CHAR(36)       NOT NULL,
  credential_id VARCHAR(1400)  CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  public_key    VARBINARY(4096) NOT NULL,
  counter       BIGINT UNSIGNED NOT NULL,
  label         VARCHAR(60)    NOT NULL,
  created_at    DATETIME(3)    NOT NULL,
  last_used_at  DATETIME(3)    NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_passkeys_credential (credential_id),
  KEY idx_passkeys_user (user_id),
  CONSTRAINT fk_passkeys_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge  VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  user_id    CHAR(36)    NULL,
  expires_at DATETIME(3) NOT NULL,
  PRIMARY KEY (challenge),
  KEY idx_webauthn_challenges_expiry (expires_at),
  CONSTRAINT fk_webauthn_challenges_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
