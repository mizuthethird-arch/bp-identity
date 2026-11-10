import { parseEnv } from '../src/config/env.js';
import { createPool } from '../src/db/pool.js';
import { seedFirstVenue } from '../src/db/seed/reference-data.js';

const env = parseEnv(process.env);
if (env.NODE_ENV === 'production') {
  throw new Error('The reference seed runs in development and test only');
}

const pool = createPool(env);
try {
  const venueId = await seedFirstVenue(pool);
  process.stdout.write(`reference data seeded for venue ${venueId}\n`);
} finally {
  await pool.end();
}
