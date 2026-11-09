-- Migration 0006 — staff password reset tokens.
-- Depends on 0001_identity_schema.sql. Forward-only. Reviewed before running outside tests.
-- Stores only the SHA-256 of each token. The raw token exists in the email and nowhere else.

CREATE TABLE IF NOT EXISTS identity_password_resets (
  id          CHAR(36)     NOT NULL,
  user_id     CHAR(36)     NOT NULL,
  token_hash  BINARY(32)   NOT NULL,
  expires_at  DATETIME(3)  NOT NULL,
  used_at     DATETIME(3)  NULL,
  created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_password_resets_hash (token_hash),
  KEY idx_identity_password_resets_user (user_id, used_at),
  CONSTRAINT fk_password_resets_user FOREIGN KEY (user_id) REFERENCES identity_users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
