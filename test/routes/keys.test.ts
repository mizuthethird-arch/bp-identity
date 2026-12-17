import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import { createLocalJWKSet, jwtVerify, type JWK } from 'jose';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { importSigningKey } from '../../src/auth/signing-keys.js';
import { issueServiceToken, loadServiceClients } from '../../src/auth/service-token.service.js';
import { createKeysRouter } from '../../src/routes/keys.js';

const ISSUER = 'https://identity.barpraza.test';
const privateJwk = {
  ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }),
  kid: 'k1',
};
const keys = [importSigningKey(privateJwk)];
const config = {
  clients: [{ id: 'scheduler', scopes: ['jobs.run', 'exports.write'], secret: 'scheduler-secret' }],
  keys,
  activeKid: 'k1',
  issuer: ISSUER,
  ttlSeconds: 300,
};
const app = express().use(createKeysRouter(keys, config));

function token(fields: Record<string, string>): request.Test {
  return request(app).post('/internal/oauth/token').type('form').send(fields);
}

const valid = {
  grant_type: 'client_credentials',
  client_id: 'scheduler',
  client_secret: 'scheduler-secret',
  scope: 'jobs.run',
};

describe('GET /.well-known/jwks.json', () => {
  it('publishes the public keys only, cacheable for five minutes', async () => {
    const res = await request(app).get('/.well-known/jwks.json');
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('public, max-age=300');
    const body = res.body as { keys: Record<string, unknown>[] };
    expect(body.keys).toHaveLength(1);
    expect(body.keys[0]).toMatchObject({
      kid: 'k1',
      kty: 'EC',
      crv: 'P-256',
      use: 'sig',
      alg: 'ES256',
    });
    expect(body.keys[0]).not.toHaveProperty('d');
  });
});

describe('POST /internal/oauth/token', () => {
  it('issues a five-minute service token verifiable with the JWKS', async () => {
    const res = await token(valid);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const body = res.body as { access_token: string; token_type: string; expires_in: number };
    expect(body.token_type).toBe('Bearer');
    expect(body.expires_in).toBe(300);
    const jwks = createLocalJWKSet(
      (await request(app).get('/.well-known/jwks.json')).body as { keys: JWK[] },
    );
    const { payload } = await jwtVerify(body.access_token, jwks, {
      issuer: ISSUER,
      audience: 'service',
    });
    expect(payload.sub).toBe('scheduler');
    expect(payload.scope).toBe('jobs.run');
    expect(Number(payload.exp) - Number(payload.iat)).toBe(300);
  });

  it('issues several scopes the client holds', async () => {
    const res = await token({ ...valid, scope: 'jobs.run exports.write' });
    expect(res.status).toBe(200);
  });

  it.each([
    ['an unknown client', { client_id: 'nobody' }],
    ['a wrong secret', { client_secret: 'wrong' }],
    ['a scope the client does not hold', { scope: 'audit.view' }],
    ['no scope', { scope: '' }],
  ])('answers 401 invalid_client for %s', async (_name, change) => {
    const res = await token({ ...valid, ...change });
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: 'invalid_client' });
  });

  it('answers 400 for another grant type or a missing body', async () => {
    expect((await token({ ...valid, grant_type: 'password' })).status).toBe(400);
    expect((await request(app).post('/internal/oauth/token')).status).toBe(400);
  });
});

describe('loadServiceClients', () => {
  it('reads the scopes and the secret file of each client', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clients-'));
    writeFileSync(join(dir, 'service_client_secret_scheduler'), 'from-file\n');
    expect(loadServiceClients(['scheduler=jobs.run exports.write'], dir)).toEqual([
      { id: 'scheduler', scopes: ['jobs.run', 'exports.write'], secret: 'from-file' },
    ]);
  });

  it('gives a client listed without scopes none', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clients-'));
    writeFileSync(join(dir, 'service_client_secret_ops'), 's');
    expect(loadServiceClients(['ops'], dir)).toEqual([{ id: 'ops', scopes: [], secret: 's' }]);
  });
});

describe('issueServiceToken', () => {
  it('uses the current time for the token window', async () => {
    const issued = await issueServiceToken(
      'scheduler',
      'scheduler-secret',
      'jobs.run',
      config,
      new Date('2026-01-01T00:00:00Z'),
    );
    expect(issued?.expires_in).toBe(300);
  });
});

describe('T049 POST /internal/oauth/token behind a limiter', () => {
  it('runs the limiter after the body is read, so it can key on client_id', async () => {
    const seen: unknown[] = [];
    const limited = express().use(
      createKeysRouter(keys, config, (req, res) => {
        seen.push((req.body as Record<string, unknown>)['client_id']);
        res.status(429).json({ error: 'rate_limited' });
      }),
    );
    const res = await request(limited).post('/internal/oauth/token').type('form').send(valid);
    expect(res.status).toBe(429);
    expect(seen).toEqual(['scheduler']);
  });
});
