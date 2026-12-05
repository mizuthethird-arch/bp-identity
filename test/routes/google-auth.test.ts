import express, { type Express } from 'express';
import { errorHandler } from '@barpraza/service-kit';
import { decodeJwt, exportJWK, generateKeyPair } from 'jose';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import type {
  GoogleSignInInput,
  GoogleSignInResult,
  GoogleSignInService,
} from '../../src/auth/google-sign-in.service.js';
import type { RefreshTokenService } from '../../src/auth/refresh-token.service.js';
import type { SigningKey, StaffTokenConfig } from '../../src/auth/staff-token.js';
import { createAuthLimits } from '../../src/middleware/auth-limits.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { createGoogleAuthRouter, type GoogleAuthRouterDeps } from '../../src/routes/google-auth.js';
import { OidcUnavailableError } from '../../src/ports/oidc.js';
import { loginCsrf, LOGIN_ORIGIN } from '../helpers/login-csrf.js';

const KID = 'route-test-key';
const SIGN_IN_BODY = {
  code: 'code-1',
  code_verifier: 'v'.repeat(43),
  nonce: 'nonce-1',
  surface: 'pwa',
};

interface Recording {
  service: GoogleSignInService;
  inputs: GoogleSignInInput[];
}

/** A stand-in service that records each input and answers with the given outcome. */
function recording(answer: () => Promise<GoogleSignInResult>): Recording {
  const inputs: GoogleSignInInput[] = [];
  return {
    inputs,
    service: {
      signIn: (input) => {
        inputs.push(input);
        return answer();
      },
    },
  };
}

function answering(result: GoogleSignInResult): Recording {
  return recording(() => Promise.resolve(result));
}

function failing(error: Error): Recording {
  return recording(() => Promise.reject(error));
}

async function signingConfig(): Promise<StaffTokenConfig> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const key: SigningKey = {
    kid: KID,
    privateJwk: { ...(await exportJWK(privateKey)), kid: KID, alg: 'ES256' },
    publicJwk: { ...(await exportJWK(publicKey)), kid: KID, alg: 'ES256' },
  };
  return {
    keys: [key],
    activeKid: KID,
    issuer: 'bar-praza-api',
    audience: 'staff',
    clockSkewSeconds: 30,
  };
}

async function appWith(service: GoogleSignInService | null): Promise<Express> {
  const staffSigning = await signingConfig();
  const deps: GoogleAuthRouterDeps = {
    limits: createAuthLimits(createMemoryStore(), 'bp_dev'),
    signIn: service,
    refreshTokens: {
      issue: () => Promise.resolve({ token: 'refresh-token-value' }),
    } as unknown as RefreshTokenService,
    permissionsForRole: () => Promise.resolve(['shifts.read']),
    staffSigning,
    staffName: () => Promise.resolve('Staff'),
    customerSigning: { ...staffSigning, audience: 'customer' },
    cookies: { prefix: '', secure: false },
    accessTtlSeconds: 900,
    refreshTtlSeconds: 43200,
    csrfAllowedOrigins: [LOGIN_ORIGIN],
  };
  const app = express();
  app.use(express.json());
  app.use(createGoogleAuthRouter(deps));
  app.use(errorHandler);
  return app;
}

function post(app: Express, body: object = SIGN_IN_BODY, cookie: string[] = []): request.Test {
  return request(app)
    .post('/api/v1/auth/google')
    .use(loginCsrf(...cookie))
    .send(body);
}

describe('POST /api/v1/auth/google, router outcomes', () => {
  it('answers not_found when Google sign-in is not configured', async () => {
    const res = await post(await appWith(null));

    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: { code: 'not_found', message: 'Not found' } });
  });

  it('answers validation_error for a body outside the contract', async () => {
    const { service } = answering({ outcome: 'invalid' });

    const res = await post(await appWith(service), { ...SIGN_IN_BODY, surface: 'admin' });

    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ error: { code: 'validation_error' } });
  });

  it('answers 401 oidc_invalid for a refused sign-in', async () => {
    const { service } = answering({ outcome: 'invalid' });

    const res = await post(await appWith(service));

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'oidc_invalid', message: 'Google sign-in failed' } });
  });

  it('answers 403 no_panel_access with the password sign-in body', async () => {
    const { service } = answering({ outcome: 'no_panel_access' });

    const res = await post(await appWith(service));

    expect(res.status).toBe(403);
    expect(res.body).toEqual({
      error: { code: 'no_panel_access', message: 'No panel access for this account' },
    });
  });

  it('answers 502 oidc_unavailable when the provider is unavailable', async () => {
    const { service } = failing(new OidcUnavailableError());

    const res = await post(await appWith(service));

    expect(res.status).toBe(502);
    expect(res.body).toEqual({
      error: { code: 'oidc_unavailable', message: 'Google sign-in is unavailable' },
    });
  });

  it('passes other failures to the error handler without detail', async () => {
    const { service } = failing(new Error('connection to db refused'));

    const res = await post(await appWith(service));

    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toContain('connection');
  });

  it('sets the customer cookies only for a customer sign-in', async () => {
    const { service } = answering({
      outcome: 'customer',
      sessionId: 'session-1',
      account: { id: 'user-1', email: 'ana@example.test', displayName: 'Ana', locale: 'es' },
    });

    const res = await post(await appWith(service));

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      user: { id: 'user-1', email: 'ana@example.test', display_name: 'Ana', locale: 'es' },
    });
    const cookies = String(res.headers['set-cookie']);
    expect(cookies).toContain('bp_c_at=');
    expect(cookies).toContain('bp_c_rt=refresh-token-value');
    expect(cookies).not.toContain('bp_s_');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('sets the staff cookies with amr google for a panel sign-in', async () => {
    const { service } = answering({
      outcome: 'staff',
      sessionId: 'session-2',
      user: { id: 'user-2', email: 'staff@example.test', displayName: 'Staff' },
      staff: { id: 'staff-2', venueId: 'venue-2', role: 'owner' },
    });

    const res = await post(await appWith(service), { ...SIGN_IN_BODY, surface: 'panel' });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      staff_id: 'staff-2',
      role: 'owner',
      permissions: ['shifts.read'],
    });
    const cookies = String(res.headers['set-cookie']);
    expect(cookies).toContain('bp_s_at=');
    expect(cookies).toContain('bp_s_rt=refresh-token-value');
    expect(cookies).not.toContain('bp_c_');
    const access = /bp_s_at=([^;]+)/.exec(cookies)?.[1] ?? '';
    expect(decodeJwt(access)).toMatchObject({
      sub: 'user-2',
      sid: 'session-2',
      stf: 'staff-2',
      amr: 'google',
      venue_id: 'venue-2',
      role: 'owner',
      permissions: ['shifts.read'],
      name: 'Staff',
    });
  });

  it('passes the remembered-device cookie to the service, or null when it is empty', async () => {
    const { service, inputs } = answering({ outcome: 'invalid' });
    const app = await appWith(service);

    await post(app, SIGN_IN_BODY, ['bp_dev=device-token-value']);
    await post(app, SIGN_IN_BODY, ['bp_dev=']);

    expect(inputs.map((input) => input.existingDeviceToken)).toEqual(['device-token-value', null]);
  });
});
