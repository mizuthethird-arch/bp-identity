import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findActiveUserByEmail,
  markLastLogin,
} from '../../../src/auth/repositories/user.repository.js';
import {
  findActiveStaffByUserId,
  markStaffAccess,
} from '../../../src/auth/repositories/staff.repository.js';

interface RecordedCall {
  sql: string;
  params: unknown[];
}

interface FakePool {
  pool: DbPool;
  query: ReturnType<typeof vi.fn>;
  execute: ReturnType<typeof vi.fn>;
}

// mysql2 resolves to [rows, fields]; the fake mirrors that shape.
function makeFakePool(rows: unknown[] = []): FakePool {
  const query = vi.fn((..._args: unknown[]) => Promise.resolve([rows, []] as const));
  const execute = vi.fn((..._args: unknown[]) =>
    Promise.resolve([{ affectedRows: 1 }, []] as const),
  );
  const pool = { query, execute } as unknown as DbPool;
  return { pool, query, execute };
}

function firstCall(mock: { mock: { calls: unknown[][] } }): RecordedCall {
  const args = mock.mock.calls[0] ?? [];
  const [sql, params] = args;
  if (typeof sql !== 'string' || !Array.isArray(params)) {
    throw new Error('unexpected call shape');
  }
  return { sql, params };
}

const USER_ID = '29573047-daaf-11f1-a915-f2a356fa560e';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const VENUE_ID = '11111111-1111-1111-1111-111111111111';
const AT = new Date('2026-11-07T10:00:00.000Z');

const userRow = {
  id: USER_ID,
  email: 'ana@example.com',
  password_hash: '$argon2id$hash',
  display_name: 'Ana',
  is_locked: 0,
  kind: 'staff',
  locale: 'es',
};

const staffRow = {
  id: STAFF_ID,
  user_id: USER_ID,
  venue_id: VENUE_ID,
  role_key: 'owner',
};

describe('findActiveUserByEmail', () => {
  it('maps the row to a UserRecord with camelCase keys', async () => {
    const { pool } = makeFakePool([userRow]);
    await expect(findActiveUserByEmail(pool, 'ana@example.com')).resolves.toEqual({
      id: USER_ID,
      email: 'ana@example.com',
      passwordHash: '$argon2id$hash',
      displayName: 'Ana',
      isLocked: false,
      kind: 'staff',
      locale: 'es',
    });
  });

  it('returns null when no row matches', async () => {
    const { pool } = makeFakePool([]);
    await expect(findActiveUserByEmail(pool, 'nobody@example.com')).resolves.toBeNull();
  });

  it('maps is_locked = 1 to isLocked true', async () => {
    const { pool } = makeFakePool([{ ...userRow, is_locked: 1 }]);
    const user = await findActiveUserByEmail(pool, 'ana@example.com');
    expect(user?.isLocked).toBe(true);
  });

  it('keeps a NULL password_hash as null', async () => {
    const { pool } = makeFakePool([{ ...userRow, password_hash: null }]);
    const user = await findActiveUserByEmail(pool, 'ana@example.com');
    expect(user?.passwordHash).toBeNull();
  });

  it('excludes soft-deleted users in the SQL', async () => {
    const fake = makeFakePool([]);
    await findActiveUserByEmail(fake.pool, 'ana@example.com');
    const { sql } = firstCall(fake.query);
    expect(sql).toContain('deleted_at IS NULL');
    expect(sql).toContain('LIMIT 1');
  });

  it('uses a placeholder for the email and passes it unchanged', async () => {
    const fake = makeFakePool([]);
    await findActiveUserByEmail(fake.pool, 'Ana@Example.com');
    const { sql, params } = firstCall(fake.query);
    expect(sql).toContain('email = ?');
    expect(sql).not.toContain('Ana@Example.com');
    expect(params).toEqual(['Ana@Example.com']);
  });
});

describe('markLastLogin', () => {
  it('issues an UPDATE of last_login_at with params in order', async () => {
    const fake = makeFakePool();
    await markLastLogin(fake.pool, USER_ID, AT);
    const { sql, params } = firstCall(fake.execute);
    expect(sql).toMatch(/UPDATE users/);
    expect(sql).toMatch(/SET last_login_at = \?/);
    expect(sql).toMatch(/WHERE id = \?/);
    expect(params).toEqual([AT, USER_ID]);
  });
});

describe('findActiveStaffByUserId', () => {
  it('maps the joined row to a StaffRecord with camelCase keys', async () => {
    const { pool } = makeFakePool([staffRow]);
    await expect(findActiveStaffByUserId(pool, USER_ID)).resolves.toEqual({
      id: STAFF_ID,
      userId: USER_ID,
      venueId: VENUE_ID,
      roleKey: 'owner',
    });
  });

  it('returns null when the user has no active staff membership', async () => {
    const { pool } = makeFakePool([]);
    await expect(findActiveStaffByUserId(pool, USER_ID)).resolves.toBeNull();
  });

  it('filters on user_id and is_active with placeholders, joining roles', async () => {
    const fake = makeFakePool([]);
    await findActiveStaffByUserId(fake.pool, USER_ID);
    const { sql, params } = firstCall(fake.query);
    expect(sql).toContain('JOIN roles r ON r.id = sm.role_id');
    expect(sql).toContain('WHERE sm.user_id = ? AND sm.is_active = 1');
    expect(sql).not.toContain(USER_ID);
    expect(params).toEqual([USER_ID]);
  });

  it('orders by most recent access with never-accessed rows last', async () => {
    const fake = makeFakePool([]);
    await findActiveStaffByUserId(fake.pool, USER_ID);
    const { sql } = firstCall(fake.query);
    expect(sql).toContain(
      'ORDER BY sm.last_access_at IS NULL, sm.last_access_at DESC, sm.created_at ASC',
    );
    expect(sql).toContain('LIMIT 1');
  });
});

describe('markStaffAccess', () => {
  it('issues an UPDATE of last_access_at and last_access_surface with params in order', async () => {
    const fake = makeFakePool();
    await markStaffAccess(fake.pool, STAFF_ID, AT, 'panel');
    const { sql, params } = firstCall(fake.execute);
    expect(sql).toMatch(/UPDATE staff_members/);
    expect(sql).toMatch(/SET last_access_at = \?, last_access_surface = \?/);
    expect(sql).toMatch(/WHERE id = \?/);
    expect(sql).not.toContain('panel');
    expect(params).toEqual([AT, 'panel', STAFF_ID]);
  });
});
