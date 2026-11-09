import { describe, expect, it, vi } from 'vitest';
import type { PoolConnection } from 'mysql2/promise';
import type { DbPool } from '../../src/db/pool.js';
import { withTransaction } from '../../src/db/transaction.js';

function fakePool(): {
  pool: DbPool;
  conn: Record<'beginTransaction' | 'commit' | 'rollback' | 'release', ReturnType<typeof vi.fn>>;
} {
  const conn = {
    beginTransaction: vi.fn().mockResolvedValue(undefined),
    commit: vi.fn().mockResolvedValue(undefined),
    rollback: vi.fn().mockResolvedValue(undefined),
    release: vi.fn(),
  };
  const pool = { getConnection: vi.fn().mockResolvedValue(conn) } as unknown as DbPool;
  return { pool, conn };
}

describe('withTransaction', () => {
  it('commits and releases the connection when the work succeeds', async () => {
    const { pool, conn } = fakePool();
    const result = await withTransaction(pool, (c: PoolConnection) => {
      expect(c).toBe(conn);
      return Promise.resolve('done');
    });

    expect(result).toBe('done');
    expect(conn.beginTransaction).toHaveBeenCalledOnce();
    expect(conn.commit).toHaveBeenCalledOnce();
    expect(conn.rollback).not.toHaveBeenCalled();
    expect(conn.release).toHaveBeenCalledOnce();
  });

  it('rolls back, releases, and rethrows the error when the work fails', async () => {
    const { pool, conn } = fakePool();
    const failure = new Error('boom');

    await expect(withTransaction(pool, () => Promise.reject(failure))).rejects.toBe(failure);

    expect(conn.commit).not.toHaveBeenCalled();
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.release).toHaveBeenCalledOnce();
  });
});
