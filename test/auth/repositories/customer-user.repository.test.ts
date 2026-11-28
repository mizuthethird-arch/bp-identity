import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import { insertCustomerUser } from '../../../src/auth/repositories/user.repository.js';

const USER = {
  id: '29573047-daaf-11f1-a915-f2a356fa560e',
  email: 'ana@example.com',
  passwordHash: '$argon2id$hash',
  displayName: 'Ana',
  locale: 'gl',
  at: new Date('2026-11-07T10:00:00.000Z'),
};

function fakeConnection(execute: ReturnType<typeof vi.fn>): DbPool {
  return { execute } as unknown as DbPool;
}

describe('insertCustomerUser', () => {
  it('inserts a customer row with the given locale and answers true', async () => {
    const execute = vi.fn(() => Promise.resolve([{ affectedRows: 1 }, []]));

    await expect(insertCustomerUser(fakeConnection(execute), USER)).resolves.toBe(true);

    const [sql, params] = execute.mock.calls[0] as unknown as [string, unknown[]];
    expect(sql).toContain("'customer'");
    expect(params).toEqual([
      USER.id,
      USER.email,
      USER.passwordHash,
      USER.displayName,
      USER.locale,
      null,
      USER.at,
      USER.at,
    ]);
  });

  it('stores the time a provider verified the email, and no password, for a Google account', async () => {
    const execute = vi.fn(() => Promise.resolve([{ affectedRows: 1 }, []]));
    const verifiedAt = new Date('2026-11-07T09:59:00.000Z');

    await insertCustomerUser(fakeConnection(execute), {
      ...USER,
      passwordHash: null,
      emailVerifiedAt: verifiedAt,
    });

    const [, params] = execute.mock.calls[0] as unknown as [string, unknown[]];
    expect(params).toEqual([
      USER.id,
      USER.email,
      null,
      USER.displayName,
      USER.locale,
      verifiedAt,
      USER.at,
      USER.at,
    ]);
  });

  it('answers false when another account already holds the email', async () => {
    const duplicate = Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY' });
    const execute = vi.fn(() => Promise.reject(duplicate));

    await expect(insertCustomerUser(fakeConnection(execute), USER)).resolves.toBe(false);
  });

  it('rethrows any other failure', async () => {
    const lost = Object.assign(new Error('Lost connection'), { code: 'PROTOCOL_CONNECTION_LOST' });
    const execute = vi.fn(() => Promise.reject(lost));

    await expect(insertCustomerUser(fakeConnection(execute), USER)).rejects.toBe(lost);
  });
});
