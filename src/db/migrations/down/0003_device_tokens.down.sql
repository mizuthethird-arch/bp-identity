-- Reverses 0003_device_tokens.sql. Run by hand or by `pnpm migrate down`, never at startup.
-- The MODIFY fails in strict mode if any device still has one of the four kinds added by 0003.
-- That is deliberate: the down script never rewrites data to make the enum shrink.
DROP TABLE IF EXISTS identity_device_tokens;
ALTER TABLE identity_devices
  MODIFY kind ENUM('bar_tablet','staff_phone','panel_browser') NOT NULL;
