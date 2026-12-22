-- Reverses 0018_display_pairing.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Removes the pairing codes of TVs, which the old column cannot hold. Paired TVs stay in devices.
DELETE FROM device_pairing_codes WHERE kind = 'display_screen';

ALTER TABLE device_pairing_codes
  MODIFY kind ENUM('console_tablet','staff_phone') NOT NULL;
