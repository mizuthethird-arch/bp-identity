import express, { type Express, type RequestHandler } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createAuthLimits, type AuthLimits } from '../../src/middleware/auth-limits.js';
import { createMemoryStore, type RateLimitStore } from '../../src/middleware/rate-limit.js';

const DEVICE_COOKIE = '__Secure-bp_dev';

/** One app instance whose route answers the status in ?s=, behind the named limiter. */
function instance(store: RateLimitStore, pick: (limits: AuthLimits) => RequestHandler): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.post('/r', pick(createAuthLimits(store, DEVICE_COOKIE)), (req, res) => {
    res.status(Number(req.query['s'] ?? 202)).end();
  });
  return app;
}

function pair(pick: (limits: AuthLimits) => RequestHandler): [Express, Express] {
  const store = createMemoryStore();
  return [instance(store, pick), instance(store, pick)];
}

function post(app: Express, ip: string, body: object = {}, status = 202): request.Test {
  return request(app)
    .post(`/r?s=${String(status)}`)
    .set('X-Forwarded-For', ip)
    .send(body);
}

async function spend(
  apps: [Express, Express],
  times: number,
  send: (app: Express, i: number) => request.Test,
): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    expect((await send(apps[i % 2] as Express, i)).status).not.toBe(429);
  }
}

describe('T037 auth limits shared by two instances', () => {
  it('login: the 11th failed attempt in a minute from one IP is rejected on either instance', async () => {
    const apps = pair((l) => l.login);
    await spend(apps, 30, (app) => post(app, '10.0.0.1', {}, 200));
    await spend(apps, 10, (app) => post(app, '10.0.0.1', {}, 401));
    const res = await post(apps[1], '10.0.0.1', {}, 401);
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('60');
    expect((await post(apps[0], '10.0.0.2', {}, 401)).status).toBe(401);
  });

  it('magic-link: 3 per email in 15 minutes', async () => {
    const apps = pair((l) => l.magicLink);
    await spend(apps, 3, (app, i) => post(app, `10.1.0.${String(i)}`, { email: 'ana@bar.es' }));
    const res = await post(apps[0], '10.1.0.9', { email: 'ANA@bar.es' });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('900');
  });

  it('magic-link: 10 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.magicLink);
    await spend(apps, 10, (app, i) => post(app, '10.1.1.1', { email: `u${String(i)}@bar.es` }));
    expect((await post(apps[1], '10.1.1.1', { email: 'new@bar.es' })).status).toBe(429);
  });

  it('magic-link verify: 20 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.magicLinkVerify);
    await spend(apps, 20, (app) => post(app, '10.2.0.1', {}, 400));
    expect((await post(apps[0], '10.2.0.1')).status).toBe(429);
  });

  it('forgot: 3 per email in an hour', async () => {
    const apps = pair((l) => l.forgot);
    await spend(apps, 3, (app, i) => post(app, `10.3.0.${String(i)}`, { email: 'ana@bar.es' }));
    const res = await post(apps[1], '10.3.0.9', { email: 'ana@bar.es' });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('3600');
  });

  it('forgot: 10 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.forgot);
    await spend(apps, 10, (app, i) => post(app, '10.3.1.1', { email: `u${String(i)}@bar.es` }));
    expect((await post(apps[0], '10.3.1.1', { email: 'new@bar.es' })).status).toBe(429);
  });

  it('reset: 20 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.reset);
    await spend(apps, 20, (app) => post(app, '10.4.0.1', {}, 400));
    expect((await post(apps[1], '10.4.0.1')).status).toBe(429);
  });

  it('invite accept: 20 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.inviteAccept);
    await spend(apps, 20, (app) => post(app, '10.4.5.1', {}, 400));
    expect((await post(apps[1], '10.4.5.1')).status).toBe(429);
  });

  it('pin: 5 failures per device token, whatever the IP', async () => {
    const apps = pair((l) => l.pin);
    const device = (app: Express, ip: string, status: number): request.Test =>
      post(app, ip, {}, status).set('Cookie', `${DEVICE_COOKIE}=tablet-1`);
    await spend(apps, 10, (app, i) => device(app, `10.5.0.${String(i)}`, 200));
    await spend(apps, 5, (app, i) => device(app, `10.5.1.${String(i)}`, 401));
    expect((await device(apps[0], '10.5.2.1', 401)).status).toBe(429);
  });

  it('pin: 20 failures per IP across devices', async () => {
    const apps = pair((l) => l.pin);
    await spend(apps, 20, (app, i) =>
      post(app, '10.5.9.9', {}, 401).set('Cookie', `${DEVICE_COOKIE}=d-${String(i)}`),
    );
    expect(
      (await post(apps[1], '10.5.9.9', {}, 401).set('Cookie', `${DEVICE_COOKIE}=d-new`)).status,
    ).toBe(429);
  });

  it('refresh: 60 per IP in 15 minutes', async () => {
    const apps = pair((l) => l.refresh);
    await spend(apps, 60, (app) => post(app, '10.6.0.1'));
    expect((await post(apps[0], '10.6.0.1')).status).toBe(429);
  });
});

describe('T049 staff login failures are limited per email', () => {
  it('login: 5 failed attempts per email in 15 minutes, from any address', async () => {
    const apps = pair((l) => l.login);
    await spend(apps, 5, (app, i) =>
      post(app, `10.8.0.${String(i)}`, { email: 'ana@bar.es' }, 401),
    );
    const res = await post(apps[1], '10.8.0.9', { email: 'ANA@bar.es' }, 401);
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('900');
  });

  it('login: successful sign-ins do not count against the email', async () => {
    const apps = pair((l) => l.login);
    await spend(apps, 20, (app, i) => post(app, `10.8.1.${String(i)}`, { email: 'bea@bar.es' }));
    expect((await post(apps[0], '10.8.1.99', { email: 'bea@bar.es' }, 401)).status).toBe(401);
  });
});

describe('T049 pairing failures add up across addresses', () => {
  it('pair: 100 failures across addresses in 15 minutes limit every address', async () => {
    const apps = pair((l) => l.pair);
    await spend(apps, 100, (app, i) => post(app, `10.9.0.${String(i)}`, {}, 410));
    const res = await post(apps[1], '10.9.1.1', {}, 410);
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('900');
    expect((await post(apps[0], '10.9.0.1', {}, 200)).status).toBe(429);
  });

  it('pair: successful pairings do not count toward the ceiling', async () => {
    const apps = pair((l) => l.pair);
    await spend(apps, 100, (app, i) => post(app, `10.9.2.${String(i)}`, {}, 201));
    expect((await post(apps[0], '10.9.3.1', {}, 410)).status).toBe(410);
  });
});

describe('T049 audit fixes for the pairing ceiling', () => {
  it('pair: one address past its own limit does not move the ceiling', async () => {
    const apps = pair((l) => l.pair);
    for (let i = 0; i < 60; i += 1) {
      await post(apps[i % 2] as Express, '10.9.4.1', {}, 410);
    }
    await spend(apps, 95, (app, i) => post(app, `10.9.5.${String(i)}`, {}, 410));
    expect((await post(apps[0], '10.9.6.1', {}, 410)).status).toBe(429);
  });

  it('pair: malformed bodies answered 400 do not count toward the ceiling', async () => {
    const apps = pair((l) => l.pair);
    await spend(apps, 100, (app, i) => post(app, `10.9.7.${String(i)}`, {}, 400));
    expect((await post(apps[1], '10.9.8.1', {}, 410)).status).toBe(410);
  });
});

describe('T049 service token failures are limited', () => {
  it('service token: 10 failures per client id in 15 minutes, from any address', async () => {
    const apps = pair((l) => l.serviceToken);
    await spend(apps, 10, (app, i) =>
      post(app, `10.9.0.${String(i)}`, { client_id: 'scheduler' }, 401),
    );
    const res = await post(apps[0], '10.9.0.99', { client_id: 'scheduler' }, 401);
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('900');
  });

  it('service token: 30 failures per IP in 15 minutes across client ids', async () => {
    const apps = pair((l) => l.serviceToken);
    await spend(apps, 30, (app, i) => post(app, '10.9.1.1', { client_id: `c${String(i)}` }, 401));
    expect((await post(apps[1], '10.9.1.1', { client_id: 'other' }, 401)).status).toBe(429);
  });

  it('service token: issued tokens do not count', async () => {
    const apps = pair((l) => l.serviceToken);
    await spend(apps, 40, (app) => post(app, '10.9.2.1', { client_id: 'scheduler' }, 200));
  });
});
