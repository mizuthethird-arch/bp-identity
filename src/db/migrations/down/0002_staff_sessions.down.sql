-- Reverses 0002_staff_sessions.sql. Run by hand or by `pnpm migrate down`, never at startup.
DROP TABLE IF EXISTS identity_role_permissions;
DROP TABLE IF EXISTS identity_staff_pins;
DROP TABLE IF EXISTS identity_auth_attempts;
DROP TABLE IF EXISTS identity_devices;
DROP TABLE IF EXISTS identity_refresh_tokens;
