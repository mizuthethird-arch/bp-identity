import { parseEnv } from '../src/config/env.js';
import { createPool } from '../src/db/pool.js';
import { ensureDefaultVenue, seedFirstVenue } from '../src/db/seed/reference-data.js';
import { DEV_STAFF_ACCOUNTS, seedStaffAccounts } from '../src/db/seed/staff-accounts.js';

// Development and test only. Creates the default venue when it is missing, seeds its roles and
// permissions, then one active staff member per role with the development password and PIN.
// Run after the migrations: docker compose exec -T api pnpm exec tsx scripts/seed-reference.ts

const env = parseEnv(process.env);
if (env.NODE_ENV === 'production') {
  throw new Error('The reference seed runs in development and test only');
}

const pool = createPool(env);
try {
  await ensureDefaultVenue(pool, env.VENUE_ID);
  const venueId = await seedFirstVenue(pool);
  await seedStaffAccounts(pool, venueId, DEV_STAFF_ACCOUNTS);
  const staff = DEV_STAFF_ACCOUNTS.map((account) => `${account.email} (${account.role})`).join(
    ', ',
  );
  process.stdout.write(`reference data seeded for venue ${venueId}; staff: ${staff}\n`);
} finally {
  await pool.end();
}
