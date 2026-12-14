import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  saveCustomerProfile,
  setCustomerEmail,
} from '../../src/auth/repositories/customer-profile.repository.js';

const double = (query: ReturnType<typeof vi.fn>): DbPool => ({ query }) as unknown as DbPool;

describe('customer profile repository', () => {
  it('rethrows a failure that is not a duplicate email', async () => {
    const query = vi.fn(() => Promise.reject(new Error('database down')));
    await expect(setCustomerEmail(double(query), 'user-1', 'a@example.com')).rejects.toThrow(
      'database down',
    );
  });

  it('answers false when the email belongs to another account', async () => {
    const query = vi.fn(() =>
      Promise.reject(Object.assign(new Error('duplicate'), { code: 'ER_DUP_ENTRY' })),
    );
    expect(await setCustomerEmail(double(query), 'user-1', 'a@example.com')).toBe(false);
  });

  it('writes nothing when no field changes', async () => {
    const query = vi.fn();
    await saveCustomerProfile(double(query), 'user-1', {});
    expect(query).not.toHaveBeenCalled();
  });
});
