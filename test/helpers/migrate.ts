import {
  migrateDown as kitMigrateDown,
  runMigrations as kitRunMigrations,
  type DbPool,
} from '@barpraza/service-kit';

const DIR = 'migrations';

/** Applies every pending migration of this service. */
export const runMigrations = (pool: DbPool): Promise<string[]> => kitRunMigrations(pool, DIR);

/** Reverts the last `steps` migrations of this service. */
export const migrateDown = (pool: DbPool, steps: number): Promise<string[]> =>
  kitMigrateDown(pool, steps, DIR);
