import express, { type Express, type RequestHandler } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import type { StaffPrincipal } from '../../src/middleware/require-staff.js';
import { createAdminLimits, type AdminLimits } from '../../src/middleware/admin-limits.js';
import { createMemoryStore, type RateLimitStore } from '../../src/middleware/rate-limit.js';

/** One app instance behind the named limiter. The acting staff id comes from x-staff, as requireStaff sets it. */
function instance(store: RateLimitStore, pick: (limits: AdminLimits) => RequestHandler): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use((req, _res, next) => {
    const staffId = req.headers['x-staff'];
    if (typeof staffId === 'string') req.staff = { staffId } as StaffPrincipal;
    next();
  });
  app.post('/r', pick(createAdminLimits(store)), (_req, res) => {
    res.status(200).end();
  });
  return app;
}

function send(app: Express, ip: string, staffId: string): request.Test {
  return request(app).post('/r').set('X-Forwarded-For', ip).set('X-Staff', staffId);
}

async function spend(
  times: number,
  send: (i: number) => request.Test,
  status = 200,
): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    expect((await send(i)).status, `request ${String(i + 1)}`).toBe(status);
  }
}

describe('T049 admin mutation limits per acting staff and per address', () => {
  it('edit: 60 requests per staff in 15 minutes, then 429 with Retry-After', async () => {
    const app = instance(createMemoryStore(), (l) => l.edit);
    await spend(60, () => send(app, '10.7.0.1', 'staff-a'));
    const res = await send(app, '10.7.0.1', 'staff-a');
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('900');
    expect(res.body).toEqual({
      error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
    });
  });

  it('edit: another staff member on the same address is not held back', async () => {
    const app = instance(createMemoryStore(), (l) => l.edit);
    await spend(60, () => send(app, '10.7.1.1', 'staff-a'));
    expect((await send(app, '10.7.1.1', 'staff-a')).status).toBe(429);
    expect((await send(app, '10.7.1.1', 'staff-b')).status).toBe(200);
  });

  it('edit: 300 requests per address in 15 minutes whoever sends them', async () => {
    const app = instance(createMemoryStore(), (l) => l.edit);
    await spend(300, (i) => send(app, '10.7.2.1', `staff-${String(i)}`));
    expect((await send(app, '10.7.2.1', 'staff-new')).status).toBe(429);
    expect((await send(app, '10.7.2.2', 'staff-new')).status).toBe(200);
  });

  it('invite: 20 per staff in an hour', async () => {
    const app = instance(createMemoryStore(), (l) => l.invite);
    await spend(20, () => send(app, '10.7.3.1', 'staff-a'));
    const res = await send(app, '10.7.3.1', 'staff-a');
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('3600');
  });

  it('pin: 30 per staff in 15 minutes', async () => {
    const app = instance(createMemoryStore(), (l) => l.pin);
    await spend(30, () => send(app, '10.7.4.1', 'staff-a'));
    expect((await send(app, '10.7.4.1', 'staff-a')).status).toBe(429);
    expect((await send(app, '10.7.4.1', 'staff-b')).status).toBe(200);
  });

  it('pairing codes: 20 per staff in an hour', async () => {
    const app = instance(createMemoryStore(), (l) => l.pairingCodes);
    await spend(20, () => send(app, '10.7.5.1', 'staff-a'));
    const res = await send(app, '10.7.5.1', 'staff-a');
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('3600');
  });

  it('counts across two instances that share one store', async () => {
    const store = createMemoryStore();
    const apps = [instance(store, (l) => l.edit), instance(store, (l) => l.edit)] as const;
    await spend(30, () => send(apps[0], '10.7.6.1', 'staff-a'));
    await spend(30, () => send(apps[1], '10.7.6.1', 'staff-a'));
    expect((await send(apps[0], '10.7.6.1', 'staff-a')).status).toBe(429);
  });
});
