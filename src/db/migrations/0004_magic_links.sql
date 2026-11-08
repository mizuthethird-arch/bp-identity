-- Migration 0004 — magic-link sign-in tokens for staff.
-- Depends on 0001_identity_schema.sql. Forward-only. Reviewed before running outside tests.
-- Stores only the SHA-256 of each token. The raw token exists in the email and nowhere else.

CREATE TABLE IF NOT EXISTS identity_magic_links (
  id              CHAR(36)      NOT NULL,
  user_id         CHAR(36)      NOT NULL,
  token_hash      BINARY(32)    NOT NULL,
  remember_device TINYINT(1)    NOT NULL DEFAULT 0,
  expires_at      DATETIME(3)   NOT NULL,
  used_at         DATETIME(3)   NULL,
  ip_hash         VARBINARY(32) NULL,
  created_at      DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_magic_links_hash (token_hash),
  KEY idx_identity_magic_links_user (user_id, used_at),
  CONSTRAINT fk_magic_links_user FOREIGN KEY (user_id) REFERENCES identity_users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
