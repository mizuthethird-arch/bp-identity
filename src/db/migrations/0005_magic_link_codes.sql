-- Migration 0005 — six-digit codes for magic-link sign-in.
-- Depends on 0004_magic_links.sql. Forward-only. Reviewed before running outside tests.
-- One code per link row. Stores only an HMAC-SHA-256 of the code with a server pepper.
-- A separate table keeps this migration idempotent: the runner re-applies every file.

CREATE TABLE IF NOT EXISTS identity_magic_link_codes (
  magic_link_id  CHAR(36)     NOT NULL,
  code_hash      BINARY(32)   NOT NULL,
  code_attempts  SMALLINT     NOT NULL DEFAULT 0,
  created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (magic_link_id),
  CONSTRAINT fk_magic_link_codes_link FOREIGN KEY (magic_link_id) REFERENCES identity_magic_links (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
