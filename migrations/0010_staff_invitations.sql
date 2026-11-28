-- Migration 0010 — staff invitation links.
-- Depends on 0001_identity_schema.sql. Reversible: see migrations/down/0010_staff_invitations.down.sql.
-- Stores only the SHA-256 of each token. The raw token exists in the email and nowhere else.

CREATE TABLE IF NOT EXISTS staff_invitations (
  id          CHAR(36)     NOT NULL,
  staff_id    CHAR(36)     NOT NULL,
  token_hash  BINARY(32)   NOT NULL,
  expires_at  DATETIME(3)  NOT NULL,
  used_at     DATETIME(3)  NULL,
  created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_staff_invitations_hash (token_hash),
  KEY idx_identity_staff_invitations_staff (staff_id, used_at),
  CONSTRAINT fk_staff_invitations_staff FOREIGN KEY (staff_id) REFERENCES staff_members (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
