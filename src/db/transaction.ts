import type { PoolConnection } from 'mysql2/promise';
import type { DbPool } from './pool.js';

/**
 * Runs work inside one transaction on a single connection. Commits when the work
 * resolves, rolls back and rethrows when it rejects, and always releases the connection.
 */
export async function withTransaction<T>(
  pool: DbPool,
  work: (conn: PoolConnection) => Promise<T>,
): Promise<T> {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const result = await work(conn);
    await conn.commit();
    return result;
  } catch (error) {
    await conn.rollback();
    throw error;
  } finally {
    conn.release();
  }
}

/** Anything that runs queries: the pool for single statements, a connection inside a transaction. */
export type Db = DbPool | PoolConnection;
