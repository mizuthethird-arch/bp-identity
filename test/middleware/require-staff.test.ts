import express, { type Express } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  requireStaff,
  type StaffAccessClaimsLike,
  type StaffAuthDeps,
} from '../../src/middleware/require-staff.js';

const COOKIE = 'access';
const TOKEN = 'valid-token';

const CLAIMS: StaffAccessClaimsLike = {
  sub: 'user-1',
  sid: 'session-1',
  stf: 'staff-1',
  vid: 'venue-1',
  rol: 'manager',
  dev: 'device-1',
  amr: 'password',
};

interface Harness {
  deps: StaffAuthDeps;
  roleLookups: string[];
}

function harness(overrides: Partial<StaffAuthDeps> = {}): Harness {
  const roleLookups: string[] = [];
  const deps: StaffAuthDeps = {
    accessCookieName: COOKIE,
    verifyAccess: (token) => Promise.resolve(token === TOKEN ? CLAIMS : null),
    isSessionAndStaffActive: () => Promise.resolve(true),
    permissionsForRole: (roleKey) => {
      roleLookups.push(roleKey);
      return Promise.resolve(['orders:read', 'orders:write']);
    },
    ...overrides,
  };
  return { deps, roleLookups };
}

function buildApp(
  deps: StaffAuthDeps,
  permission?: string,
  options?: { deactivatedStaffIs403: boolean },
): Express {
  const app = express();
  app.get('/protected', requireStaff(deps, permission, options), (req, res) => {
    res.status(200).json({ staff: req.staff ?? null });
  });
  return app;
}

describe('requireStaff', () => {
  it('returns 401 session_expired when the access cookie is missing', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps)).get('/protected');
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('returns 401 session_expired when the access cookie is empty', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=`);
    expect(res.status).toBe(401);
  });

  it('returns 401 session_expired when the token fails verification', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=forged`);
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('returns 401 when the verified claims carry no subject', async () => {
    const { deps } = harness({
      verifyAccess: () => Promise.resolve({ ...CLAIMS, sub: '' }),
    });
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(401);
  });

  it('returns 401 session_expired when the session or staff is inactive', async () => {
    const { deps } = harness({
      isSessionAndStaffActive: () => Promise.resolve(false),
    });
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  describe('with deactivatedStaffIs403', () => {
    const inactive = { isSessionAndStaffActive: () => Promise.resolve(false) };
    const options = { deactivatedStaffIs403: true };

    it('returns 403 no_panel_access when the session is live but the staff member is deactivated', async () => {
      const { deps } = harness({ ...inactive, isStaffDeactivated: () => Promise.resolve(true) });
      const res = await request(buildApp(deps, undefined, options))
        .get('/protected')
        .set('Cookie', `${COOKIE}=${TOKEN}`);
      expect(res.status).toBe(403);
      expect(res.body).toEqual({
        error: { code: 'no_panel_access', message: 'No panel access for this account' },
      });
    });

    it('keeps 401 when the session itself is dead', async () => {
      const { deps } = harness({ ...inactive, isStaffDeactivated: () => Promise.resolve(false) });
      const res = await request(buildApp(deps, undefined, options))
        .get('/protected')
        .set('Cookie', `${COOKIE}=${TOKEN}`);
      expect(res.status).toBe(401);
    });

    it('keeps 401 when no deactivation check is configured', async () => {
      const { deps } = harness(inactive);
      const res = await request(buildApp(deps, undefined, options))
        .get('/protected')
        .set('Cookie', `${COOKIE}=${TOKEN}`);
      expect(res.status).toBe(401);
    });

    it('is off by default: a deactivated staff member still gets 401', async () => {
      const { deps } = harness({ ...inactive, isStaffDeactivated: () => Promise.resolve(true) });
      const res = await request(buildApp(deps))
        .get('/protected')
        .set('Cookie', `${COOKIE}=${TOKEN}`);
      expect(res.status).toBe(401);
    });
  });

  it('passes a valid token with the permission present and sets req.staff', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps, 'orders:read'))
      .get('/protected')
      .set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      staff: {
        userId: 'user-1',
        staffId: 'staff-1',
        venueId: 'venue-1',
        sessionId: 'session-1',
        role: 'manager',
        deviceId: 'device-1',
        amr: 'password',
        permissions: ['orders:read', 'orders:write'],
      },
    });
  });

  it('maps an absent dev claim to deviceId null', async () => {
    const { dev: _dev, ...withoutDevice } = CLAIMS;
    const { deps } = harness({
      verifyAccess: () => Promise.resolve(withoutDevice),
    });
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ staff: { deviceId: null } });
  });

  it('returns 403 forbidden when the required permission is missing', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps, 'reports:export'))
      .get('/protected')
      .set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: { code: 'forbidden', message: 'Insufficient permissions' } });
  });

  it('passes without a permission requirement when none is given', async () => {
    const { deps } = harness({ permissionsForRole: () => Promise.resolve([]) });
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(200);
  });

  it('sets Cache-Control: no-store on success', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('sets Cache-Control: no-store on failure responses', async () => {
    const { deps } = harness();
    const res = await request(buildApp(deps, 'reports:export')).get('/protected');
    expect(res.status).toBe(401);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('passes the claims role name to permissionsForRole', async () => {
    const { deps, roleLookups } = harness();
    await request(buildApp(deps)).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(roleLookups).toEqual(['manager']);
  });

  it('forwards dependency failures to the error handler instead of answering 401', async () => {
    const { deps } = harness({
      isSessionAndStaffActive: () => Promise.reject(new Error('db down')),
    });
    const app = express();
    app.get('/protected', requireStaff(deps), (_req, res) => {
      res.status(200).json({});
    });
    app.use(
      (
        _error: unknown,
        _req: express.Request,
        res: express.Response,
        _next: express.NextFunction,
      ) => {
        res.status(500).json({ error: { code: 'internal', message: 'Internal server error' } });
      },
    );
    const res = await request(app).get('/protected').set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(500);
  });
});
