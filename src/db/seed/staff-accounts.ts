import { randomUUID } from 'node:crypto';
import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import { z } from 'zod';
import { createPinService } from '../../auth/pin.service.js';
import type { DbPool } from '../pool.js';
import { ROLE_IDS } from './reference-data.js';

// Development and test accounts: one active staff member per role. Their passwords and PINs
// are known to everyone who has this repository, so the seed script refuses production.

/** The password of every development account. */
export const DEV_PASSWORD = 'Str0ng!Pass#1';

const staffAccountSchema = z.object({
  email: z.email(),
  displayName: z.string().min(1).max(80),
  role: z.enum(['owner', 'floor', 'kitchen']),
  pin: z.string().regex(/^\d{4}$/),
});

export type StaffAccountSeed = z.infer<typeof staffAccountSchema>;

export const DEV_STAFF_ACCOUNTS: readonly StaffAccountSeed[] = [
  { email: 'encargado@example.com', displayName: 'Encargado Test', role: 'owner', pin: '4321' },
  { email: 'sala@example.com', displayName: 'Sala Test', role: 'floor', pin: '2468' },
  { email: 'cocina@example.com', displayName: 'Cocina Test', role: 'kitchen', pin: '1357' },
];

// Each lookup must return exactly one row. The tuple schemas check that and return the values
// without an optional access.
const oneId = z.tuple([z.object({ id: z.string() })]);
const oneCount = z.tuple([z.object({ n: z.coerce.number() })]);

/**
 * Creates each account's user, staff membership and PIN in the given venue. Existing rows are
 * left as they are, so running it again changes nothing. The input is validated before any
 * write, so a bad account writes nothing.
 */
export async function seedStaffAccounts(
  pool: DbPool,
  venueId: string,
  accounts: readonly StaffAccountSeed[],
): Promise<void> {
  const valid = z.array(staffAccountSchema).parse(accounts);
  const passwordHash = await argon2.hash(DEV_PASSWORD);
  const pins = createPinService({ pool });

  for (const account of valid) {
    await pool.execute(
      `INSERT IGNORE INTO identity_users (id, email, password_hash, display_name, kind, is_locked)
       VALUES (?, ?, ?, ?, 'staff', 0)`,
      [randomUUID(), account.email, passwordHash, account.displayName],
    );
    const [users] = await pool.query<RowDataPacket[]>(
      'SELECT id FROM identity_users WHERE email = ?',
      [account.email],
    );
    const [{ id: userId }] = oneId.parse(users);

    await pool.execute(
      `INSERT IGNORE INTO identity_staff_members
         (id, venue_id, user_id, role_id, display_name, is_active)
       VALUES (?, ?, ?, ?, ?, 1)`,
      [randomUUID(), venueId, userId, ROLE_IDS[account.role], account.displayName],
    );
    const [staff] = await pool.query<RowDataPacket[]>(
      'SELECT id FROM identity_staff_members WHERE venue_id = ? AND user_id = ?',
      [venueId, userId],
    );
    const [{ id: staffId }] = oneId.parse(staff);

    const [pinRows] = await pool.query<RowDataPacket[]>(
      'SELECT COUNT(*) AS n FROM identity_staff_pins WHERE staff_id = ?',
      [staffId],
    );
    const [{ n: pinCount }] = oneCount.parse(pinRows);
    if (pinCount === 0) {
      await pins.setPin(staffId, account.pin);
    }
  }
}
