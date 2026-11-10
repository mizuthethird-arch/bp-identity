import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findPermissionsByRoleId,
  findPermissionsByRoleKey,
  removePermissionFromRole,
} from '../../../src/auth/repositories/role-permission.repository.js';

const ROLE_ID = '11111111-1111-4111-8111-111111111111';

function makeFakePool(query: ReturnType<typeof vi.fn>, execute: ReturnType<typeof vi.fn>): DbPool {
  return { query, execute } as unknown as DbPool;
}

function row(permission: string): RowDataPacket {
  return { permission } as unknown as RowDataPacket;
}

describe('findPermissionsByRoleId', () => {
  it('queries by role_id with a placeholder and orders by permission', async () => {
    const query = vi.fn().mockResolvedValue([[row('staff.manage'), row('audit.view')], []]);
    const execute = vi.fn();

    const result = await findPermissionsByRoleId(makeFakePool(query, execute), ROLE_ID);

    expect(query).toHaveBeenCalledTimes(1);
    expect(execute).not.toHaveBeenCalled();
    const [sql, params] = query.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('SELECT permission');
    expect(sql).toContain('FROM identity_role_permissions');
    expect(sql).toContain('WHERE role_id = ?');
    expect(sql).toContain('ORDER BY permission');
    expect(params).toEqual([ROLE_ID]);
    expect(result).toEqual(['staff.manage', 'audit.view']);
  });

  it('does not interpolate the role id into the SQL', async () => {
    const query = vi.fn().mockResolvedValue([[], []]);
    const execute = vi.fn();

    await findPermissionsByRoleId(makeFakePool(query, execute), ROLE_ID);

    const [sql] = query.mock.calls[0] as [string, unknown[]];
    expect(sql).not.toContain(ROLE_ID);
  });

  it('returns an empty array when the role has no permissions', async () => {
    const query = vi.fn().mockResolvedValue([[], []]);
    const execute = vi.fn();

    await expect(findPermissionsByRoleId(makeFakePool(query, execute), ROLE_ID)).resolves.toEqual(
      [],
    );
  });
});

describe('findPermissionsByRoleKey', () => {
  it('joins identity_roles and filters on the role name', async () => {
    const query = vi.fn().mockResolvedValue([[row('audit.view')], []]);
    const execute = vi.fn();

    const result = await findPermissionsByRoleKey(makeFakePool(query, execute), 'owner');

    const [sql, params] = query.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('FROM identity_role_permissions rp');
    expect(sql).toContain('JOIN identity_roles r ON r.id = rp.role_id');
    expect(sql).toContain('WHERE r.`key` = ?');
    expect(sql).toContain('ORDER BY rp.permission');
    expect(params).toEqual(['owner']);
    expect(result).toEqual(['audit.view']);
  });

  it('maps multiple rows in the order returned by the database', async () => {
    const query = vi
      .fn()
      .mockResolvedValue([
        [row('audit.view'), row('customers.privacy'), row('devices.manage')],
        [],
      ]);
    const execute = vi.fn();

    await expect(findPermissionsByRoleKey(makeFakePool(query, execute), 'owner')).resolves.toEqual([
      'audit.view',
      'customers.privacy',
      'devices.manage',
    ]);
  });

  it('returns an empty array when the role has no permissions', async () => {
    const query = vi.fn().mockResolvedValue([[], []]);
    const execute = vi.fn();

    await expect(
      findPermissionsByRoleKey(makeFakePool(query, execute), 'kitchen'),
    ).resolves.toEqual([]);
  });
});

describe('removePermissionFromRole', () => {
  it('deletes with both placeholders in role-then-permission order', async () => {
    const header = { affectedRows: 1 } as unknown as ResultSetHeader;
    const query = vi.fn();
    const execute = vi.fn().mockResolvedValue([header, []]);

    const removed = await removePermissionFromRole(
      makeFakePool(query, execute),
      ROLE_ID,
      'payments.refund',
    );

    expect(removed).toBe(true);
    expect(query).not.toHaveBeenCalled();
    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('DELETE FROM identity_role_permissions');
    expect(sql).toContain('WHERE role_id = ? AND permission = ?');
    expect(sql).not.toContain(ROLE_ID);
    expect(sql).not.toContain('payments.refund');
    expect(params).toEqual([ROLE_ID, 'payments.refund']);
  });

  it('returns false when no row is affected', async () => {
    const header = { affectedRows: 0 } as unknown as ResultSetHeader;
    const query = vi.fn();
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      removePermissionFromRole(makeFakePool(query, execute), ROLE_ID, 'audit.view'),
    ).resolves.toBe(false);
  });

  it('returns false when more than one row is affected', async () => {
    const header = { affectedRows: 2 } as unknown as ResultSetHeader;
    const query = vi.fn();
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      removePermissionFromRole(makeFakePool(query, execute), ROLE_ID, 'audit.view'),
    ).resolves.toBe(false);
  });
});
