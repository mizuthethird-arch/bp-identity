-- Reverses 0012_device_pairing_codes.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Pairing codes still unused at rollback are lost; devices paired with them are kept.
ALTER TABLE sessions DROP KEY idx_identity_sessions_device;
ALTER TABLE devices DROP KEY idx_identity_devices_venue;
DROP TABLE IF EXISTS device_pairing_codes;
