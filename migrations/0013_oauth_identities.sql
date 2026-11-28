-- Migration 0013 — Google (OpenID Connect) identities linked to a user account.
-- Depends on 0001_identity_schema.sql. Reversible: see migrations/down/0013_oauth_identities.down.sql.
-- A provider subject links to one user. The primary key on (provider, subject) is the unique rule.

CREATE TABLE IF NOT EXISTS oauth_identities (
  provider   VARCHAR(16)  NOT NULL,
  subject    VARCHAR(255) NOT NULL,
  user_id    CHAR(36)     NOT NULL,
  email      VARCHAR(254) NOT NULL COLLATE utf8mb4_unicode_ci,
  linked_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (provider, subject),
  KEY idx_identity_oauth_identities_user (user_id),
  CONSTRAINT fk_oauth_identities_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
