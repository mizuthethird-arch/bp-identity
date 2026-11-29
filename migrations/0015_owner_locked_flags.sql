-- Migration 0015 — owner-locked flags follow OWNER_LOCKED_PERMISSIONS in src/auth/permissions.ts.
-- Depends on 0007_roles_permissions.sql. Reversible: see migrations/down/0015_owner_locked_flags.down.sql.
-- Every catalog row was seeded with owner_locked = 1. Only the eight owner-locked keys stay locked.

UPDATE permissions
   SET owner_locked = 1
 WHERE `key` IN ('staff.manage', 'devices.manage', 'settings.manage', 'audit.view',
                 'integrations.manage', 'customers.privacy', 'payments.refund', 'fiscal.manage');

UPDATE permissions
   SET owner_locked = 0
 WHERE `key` NOT IN ('staff.manage', 'devices.manage', 'settings.manage', 'audit.view',
                     'integrations.manage', 'customers.privacy', 'payments.refund', 'fiscal.manage');
