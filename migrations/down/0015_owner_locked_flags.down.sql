-- Reverses 0015_owner_locked_flags.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- Restores the state the seed wrote before: every permission owner-locked.
UPDATE permissions SET owner_locked = 1;
