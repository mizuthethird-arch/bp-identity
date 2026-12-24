import { decodeJwt } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import type request from 'supertest';
import { OWNER_LOCKED_PERMISSIONS } from '../../src/auth/permissions.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { addTotp, fullSession, ownerSuite, setPin, strictClient } from '../helpers/owner-factor.js';
import { addPerson, cookieOf, type TestClient } from '../helpers/security-client.js';
import { codeNow } from '../helpers/totp-codes.js';

const PIN = '4826';
const DEVICE = '__Secure-bp_dev';
const suite = ownerSuite();
let everything: string[];
let device: string;
let signedIn: request.Response;

const permissionsOf = (res: request.Response): string[] =>
  [...(res.body as { permissions: string[] }).permissions].sort();
const withoutLocked = (): string[] =>
  everything.filter((permission) => !OWNER_LOCKED_PERMISSIONS.includes(permission));

/** What the login answer, /me and the access token say, which has to be the same. */
async function expectPermissions(
  client: TestClient,
  res: request.Response,
  expected: string[],
): Promise<void> {
  const access = cookieOf(res, 'bp_s_at');
  const claims = decodeJwt(access.replace('bp_s_at=', ''));
  expect([...(claims['permissions'] as string[])].sort()).toEqual(expected);
  client.useCookie(access);
  const me = await client.send('get', '/staff/auth/me');
  expect([me.status, permissionsOf(me)]).toEqual([200, expected]);
}

async function refresh(client: TestClient, res: request.Response): Promise<request.Response> {
  client.useCookie(cookieOf(res, 'bp_s_rt'));
  const renewed = await client.send('post', '/staff/auth/refresh');
  expect(renewed.status).toBe(204);
  return renewed;
}

async function ownerRoutes(client: TestClient): Promise<number[]> {
  const answers = [];
  for (const path of ['/staff', '/roles', '/devices']) {
    answers.push((await client.send('get', path)).status);
  }
  const { status } = await client.send('post', '/staff/auth/confirm-pin', { pin: PIN });
  return [...answers, status];
}

async function unlock(client: TestClient): Promise<request.Response> {
  client.useCookie(device);
  const res = await client.send('post', '/staff/auth/pin', { pin: PIN });
  expect(res.status).toBe(200);
  expect(res.body).toMatchObject({ staff_id: suite.owner.staffId, role: 'owner' });
  return res;
}

beforeEach(async () => {
  const { secret } = await addTotp(await fullSession(suite));
  await setPin(suite.pool, suite.owner, PIN);
  signedIn = await suite.client.login(suite.owner.email, {
    code: codeNow(secret),
    remember_device: true,
  });
  expect(signedIn.status).toBe(200);
  everything = permissionsOf(signedIn);
  device = cookieOf(signedIn, DEVICE);
});

describe('the full session of an owner', () => {
  it('keeps every permission, also after a refresh', async () => {
    expect(everything).toEqual(expect.arrayContaining([...OWNER_LOCKED_PERMISSIONS]));
    await expectPermissions(suite.client, signedIn, everything);
    expect((await suite.client.send('get', '/staff')).status).toBe(200);
    const renewed = await refresh(suite.client, signedIn);
    await expectPermissions(suite.client, renewed, everything);
    expect((await suite.client.send('get', '/staff')).status).toBe(200);
  });
});

describe('the PIN session of an owner', () => {
  it('opens for the console without the permissions of the owner alone', async () => {
    const res = await unlock(suite.client);
    expect(permissionsOf(res)).toEqual(withoutLocked());
    expect(permissionsOf(res)).toEqual(expect.arrayContaining(['orders.take', 'console.status']));
    await expectPermissions(suite.client, res, withoutLocked());
    expect(await ownerRoutes(suite.client)).toEqual([403, 403, 403, 403]);
  });

  it('does not gain them with a refresh', async () => {
    const renewed = await refresh(suite.client, await unlock(suite.client));
    await expectPermissions(suite.client, renewed, withoutLocked());
    expect(await ownerRoutes(suite.client)).toEqual([403, 403, 403, 403]);
  });

  it('does not gain them when a colleague hands over the tablet', async () => {
    const client = await fullSession(suite, await addPerson(suite.pool, ROLE_IDS.floor));
    const body = { staff_id: suite.owner.staffId, pin: PIN };
    const res = await client.send('post', '/staff/auth/switch', body);
    expect(res.status).toBe(200);
    expect(permissionsOf(res)).toEqual(withoutLocked());
    await expectPermissions(client, res, withoutLocked());
    expect(await ownerRoutes(client)).toEqual([403, 403, 403, 403]);
  });

  it('keeps every permission for an exempt owner', async () => {
    const client = strictClient(suite, { OWNER_FACTOR_EXEMPT: [suite.owner.email] });
    const res = await unlock(client);
    expect(permissionsOf(res)).toEqual(everything);
    await expectPermissions(client, res, everything);
    expect(await ownerRoutes(client)).toEqual([200, 200, 200, 204]);
    await expectPermissions(client, await refresh(client, res), everything);
  });

  it('leaves the PIN session of another role as it was', async () => {
    const floor = await addPerson(suite.pool, ROLE_IDS.floor);
    await setPin(suite.pool, floor, PIN);
    const full = await suite.client.send('get', '/staff/auth/me');
    expect(full.status).toBe(200);
    const res = await suite.client.send('post', '/staff/auth/switch', {
      staff_id: floor.staffId,
      pin: PIN,
    });
    expect(res.status).toBe(200);
    const ofFloor = await (await fullSession(suite, floor)).send('get', '/staff/auth/me');
    expect(permissionsOf(res)).toEqual(permissionsOf(ofFloor));
  });
});
