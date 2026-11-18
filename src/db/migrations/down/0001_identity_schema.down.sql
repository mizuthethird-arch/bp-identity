-- Reverses 0001_identity_schema.sql. Run by hand or by `pnpm migrate down`, never at startup.
DROP TABLE IF EXISTS identity_sessions;
DROP TABLE IF EXISTS identity_staff_members;
DROP TABLE IF EXISTS identity_users;
DROP TABLE IF EXISTS identity_roles;
DROP TABLE IF EXISTS venue_venues;
