-- Reverses 0013_oauth_identities.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Google links are lost at rollback; the user accounts they pointed at are kept.
DROP TABLE IF EXISTS oauth_identities;
