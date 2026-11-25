-- Reverses 0001_identity_schema.sql. Run by hand or by `pnpm migrate down`, never at startup.
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS staff_members;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS venues;
