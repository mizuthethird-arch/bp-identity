import { createPool as createMysqlPool, type Pool } from 'mysql2/promise';
import type { Env } from '../config/env.js';

export type DbEnv = Pick<
  Env,
  'DB_HOST' | 'DB_PORT' | 'DB_USER' | 'DB_PASSWORD' | 'DB_NAME' | 'DB_CONNECTION_LIMIT'
>;

export type DbPool = Pool;

export function createPool(env: DbEnv): DbPool {
  return createMysqlPool({
    host: env.DB_HOST,
    port: env.DB_PORT,
    user: env.DB_USER,
    password: env.DB_PASSWORD,
    database: env.DB_NAME,
    connectionLimit: env.DB_CONNECTION_LIMIT,
    waitForConnections: true,
    namedPlaceholders: false,
    connectTimeout: 5000,
  });
}

export async function pingDb(pool: DbPool): Promise<boolean> {
  try {
    await pool.query('SELECT 1');
    return true;
  } catch {
    return false;
  }
}
