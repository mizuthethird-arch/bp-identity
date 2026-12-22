-- Migration 0018 — a pairing code can also bind a TV that shows the ready order numbers.
-- Depends on 0012_device_pairing_codes.sql. Reversible: see migrations/down/0018_display_pairing.down.sql.

ALTER TABLE device_pairing_codes
  MODIFY kind ENUM('console_tablet','staff_phone','display_screen') NOT NULL;
