-- Reverses 0002_staff_sessions.sql. Run by hand or by `pnpm migrate down`, never at startup.
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS staff_pins;
DROP TABLE IF EXISTS auth_attempts;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS refresh_tokens;
