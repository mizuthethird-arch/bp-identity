import { describe, expect, it } from 'vitest';
import type request from 'supertest';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { createAuthenticator, type Authenticator } from '../helpers/authenticator.js';
import {
  ORIGIN,
  SECOND_FACTOR,
  addPasskey,
  addTotp,
  expectSignedIn,
  fullSession,
  nextStep,
  ownerSuite,
  startSecondStep,
} from '../helpers/owner-factor.js';
import {
  addPerson,
  createClient,
  errorCodeOf,
  makeApp,
  type TestClient,
} from '../helpers/security-client.js';
import { codeNow } from '../helpers/totp-codes.js';

const suite = ownerSuite();
const anotherPhone = (): Authenticator => createAuthenticator(ORIGIN);
const turnOff = (client: TestClient, secret: string): request.Test =>
  client.send('post', '/me/mfa/totp/disable', { code: codeNow(secret) });
const removeKey = (client: TestClient, id: string): request.Test =>
  client.send('delete', `/me/passkeys/${id}`);

interface Protection {
  required: boolean;
  totp_enabled: boolean;
  recovery_codes_left: number;
  passkeys: { id: string }[];
}

const protection = async (client: TestClient): Promise<Protection> =>
  (await client.send('get', '/me/mfa')).body as Protection;

function expectLastFactor(res: request.Response): void {
  expect([res.status, errorCodeOf(res)]).toEqual([409, 'last_factor']);
}

describe('removing the last factor of an owner', () => {
  it('is refused for the authenticator app', async () => {
    const client = await fullSession(suite);
    const { secret } = await addTotp(client);
    expectLastFactor(await turnOff(client, secret));
    expect(await protection(client)).toMatchObject({ totp_enabled: true, recovery_codes_left: 10 });
  });

  it('is refused for the only passkey', async () => {
    const client = await fullSession(suite);
    const { id } = await addPasskey(client, suite.phone);
    expectLastFactor(await removeKey(client, id));
    expect((await protection(client)).passkeys).toHaveLength(1);
  });

  it('is refused once one of two factors is gone', async () => {
    const client = await fullSession(suite);
    const { secret } = await addTotp(client);
    const first = await addPasskey(client, suite.phone);
    expect((await removeKey(client, first.id)).status).toBe(204);
    expectLastFactor(await turnOff(client, secret));

    nextStep();
    const second = await addPasskey(client, anotherPhone());
    expect((await turnOff(client, secret)).status).toBe(204);
    expectLastFactor(await removeKey(client, second.id));
  });

  it('still answers not_found for a passkey that is not theirs', async () => {
    const client = await fullSession(suite);
    await addPasskey(client, suite.phone);
    const other = await fullSession(suite, await addPerson(suite.pool, ROLE_IDS.owner));
    const { id } = await addPasskey(other, anotherPhone());
    for (const unknown of [id, 'x']) {
      const res = await removeKey(client, unknown);
      expect([res.status, errorCodeOf(res)]).toEqual([404, 'not_found']);
    }
  });

  it('leaves one of two passkeys removed at the same time', async () => {
    const client = await fullSession(suite);
    const first = await addPasskey(client, suite.phone);
    const second = await addPasskey(client, anotherPhone());
    const both = await Promise.all([removeKey(client, first.id), removeKey(client, second.id)]);
    expect(both.map((res) => res.status).sort()).toEqual([204, 409]);
    expect((await protection(client)).passkeys).toHaveLength(1);
  });

  it('leaves the app or the passkey when both are removed at the same time', async () => {
    const client = await fullSession(suite);
    const { secret } = await addTotp(client);
    const { id } = await addPasskey(client, suite.phone);
    const both = await Promise.all([turnOff(client, secret), removeKey(client, id)]);
    expect(both.map((res) => res.status).sort()).toEqual([204, 409]);
    const { totp_enabled, passkeys } = await protection(client);
    expect(Number(totp_enabled) + passkeys.length).toBe(1);
  });
});

describe('who may stay without a factor', () => {
  it('is an exempt owner', async () => {
    const client = createClient(makeApp(suite.pool, { OWNER_FACTOR_EXEMPT: ['@example.com'] }));
    await client.login(suite.owner.email);
    expect((await protection(client)).required).toBe(false);
    const { secret } = await addTotp(client);
    expect((await turnOff(client, secret)).status).toBe(204);
    const { id } = await addPasskey(client, suite.phone);
    expect((await removeKey(client, id)).status).toBe(204);
  });

  it('is any other role', async () => {
    const client = await fullSession(suite, await addPerson(suite.pool, ROLE_IDS.floor));
    expect((await protection(client)).required).toBe(false);
    const { secret } = await addTotp(client);
    expect((await turnOff(client, secret)).status).toBe(204);
    const { id } = await addPasskey(client, suite.phone);
    expect((await removeKey(client, id)).status).toBe(204);
  });

  it('is not an owner nobody exempted', async () => {
    expect((await protection(await fullSession(suite))).required).toBe(true);
  });
});

describe('the recovery codes of an owner with a passkey', () => {
  it('come with the first passkey only', async () => {
    const client = await fullSession(suite);
    const first = await addPasskey(client, suite.phone);
    expect(new Set(first.codes).size).toBe(10);
    expect((await addPasskey(client, anotherPhone())).codes).toEqual([]);
    expect((await protection(client)).recovery_codes_left).toBe(10);
    await startSecondStep(suite);
    const res = await suite.client.send('post', SECOND_FACTOR, { recovery_code: first.codes[0] });
    expectSignedIn(res, suite.owner);
  });

  it('stay the same when the passkey comes after the app', async () => {
    const client = await fullSession(suite);
    const { codes } = await addTotp(client);
    expect((await addPasskey(client, suite.phone)).codes).toEqual([]);
    await startSecondStep(suite);
    const res = await suite.client.send('post', SECOND_FACTOR, { recovery_code: codes[0] });
    expectSignedIn(res, suite.owner);
  });

  it('stay when the app is turned off and a passkey remains', async () => {
    const client = await fullSession(suite);
    const { secret, codes } = await addTotp(client);
    await addPasskey(client, suite.phone);
    expect((await turnOff(client, secret)).status).toBe(204);
    expect((await protection(client)).recovery_codes_left).toBe(10);
    await startSecondStep(suite);
    const res = await suite.client.send('post', SECOND_FACTOR, { recovery_code: codes[0] });
    expectSignedIn(res, suite.owner);
  });
});
