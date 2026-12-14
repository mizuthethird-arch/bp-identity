-- Migration 0017 — a customer asks for a new email and the change waits for the link sent to it.
CREATE TABLE IF NOT EXISTS customer_email_changes (
  id          CHAR(36)     NOT NULL,
  user_id     CHAR(36)     NOT NULL,
  new_email   VARCHAR(254) NOT NULL COLLATE utf8mb4_unicode_ci,
  token_hash  BINARY(32)   NOT NULL,
  expires_at  DATETIME(3)  NOT NULL,
  used_at     DATETIME(3),
  created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_customer_email_changes_token (token_hash),
  KEY idx_customer_email_changes_user (user_id),
  CONSTRAINT fk_customer_email_changes_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
