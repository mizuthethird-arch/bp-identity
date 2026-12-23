-- Reverses 0019_second_factor.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Authenticators, recovery codes and passkeys are lost at rollback; people sign in with their password.
DROP TABLE IF EXISTS webauthn_challenges;
DROP TABLE IF EXISTS passkeys;
DROP TABLE IF EXISTS recovery_codes;
DROP TABLE IF EXISTS mfa_factors;
