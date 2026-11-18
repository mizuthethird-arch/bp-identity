import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { parseEnv, type Env } from '../src/config/env.js';
import { createLogger } from '../src/logger.js';
import { createPool, type DbPool } from '../src/db/pool.js';
import { Writable } from 'node:stream';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_chunk, _encoding, callback) => {
    callback();
  },
});
const logger = createLogger('silent', silent);
let pool: DbPool;

interface ErrorEnvelope {
  error: { code: string; message: string };
}

function errorCode(body: unknown): string | undefined {
  return (body as ErrorEnvelope | undefined)?.error.code;
}

beforeAll(() => {
  pool = createPool(env);
});

afterAll(async () => {
  await pool.end();
});

describe('trust proxy', () => {
  it('passes TRUST_PROXY to Express, so req.ip is read through the configured hops', () => {
    const trustOf = (TRUST_PROXY: Env['TRUST_PROXY']): unknown =>
      createApp({ env: { ...env, TRUST_PROXY }, logger, pool }).get('trust proxy');
    expect(trustOf(1)).toBe(1);
    expect(trustOf(0)).toBe(0);
    expect(trustOf(['10.0.0.0/8'])).toEqual(['10.0.0.0/8']);
  });
});

describe('health endpoints', () => {
  it('GET /api/health-check returns 200 with database status when MySQL answers', async () => {
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });
    const res = await request(app).get('/api/health-check');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok', database: 'ok' });
  });

  it('GET /api/health-check returns 503 with database status when MySQL is unreachable', async () => {
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool: broken });
      const res = await request(app).get('/api/health-check');
      expect(res.status).toBe(503);
      expect(res.body).toEqual({ status: 'degraded', database: 'unavailable' });
    } finally {
      await broken.end();
    }
  });

  it('GET /healthz returns 200 when the process is up', async () => {
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });
    const res = await request(app).get('/healthz');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok' });
  });

  it('GET /readyz returns 200 when MySQL answers SELECT 1', async () => {
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });
    const res = await request(app).get('/readyz');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ready' });
  });

  it('GET /readyz returns 503 when the pool cannot reach MySQL', async () => {
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool: broken });
      const res = await request(app).get('/readyz');
      expect(res.status).toBe(503);
      expect(res.body).toEqual({ status: 'unavailable' });
    } finally {
      await broken.end();
    }
  });
});

describe('error handling [SEC]', () => {
  const app = (): ReturnType<typeof createApp> =>
    createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });

  it('returns a typed 404 for unknown routes without echoing the path', async () => {
    const payload = '<script>alert(1)</script>';
    const res = await request(app()).get(`/${encodeURIComponent(payload)}`);
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: { code: 'not_found', message: 'Route not found' } });
    expect(res.text).not.toContain('<script>');
  });

  it('rejects malformed JSON with a typed 400 and no stack trace', async () => {
    const app = createApp({
      env: { ...env, CORS_ORIGINS: [] },
      logger,
      pool,
    });
    const res = await request(app)
      .post('/healthz')
      .set('Content-Type', 'application/json')
      .send('{"name": <script>');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('bad_request');
    expect(res.text).not.toMatch(/at |\.ts:|\.js:|Error:/);
    expect(res.text).not.toContain('<script>');
  });

  it('rejects oversized payloads with 413', async () => {
    const big = JSON.stringify({ blob: 'x'.repeat(200 * 1024) });
    const res = await request(app())
      .post('/healthz')
      .set('Content-Type', 'application/json')
      .send(big);
    expect(res.status).toBe(413);
    expect(errorCode(res.body)).toBe('payload_too_large');
  });

  it('sets security headers via helmet', async () => {
    const res = await request(app()).get('/healthz');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});

describe('CORS and request IDs', () => {
  it('allows only the explicit origin list', async () => {
    const app = createApp({
      env: { ...env, CORS_ORIGINS: ['https://front.example'] },
      logger,
      pool,
    });
    const allowed = await request(app).get('/healthz').set('Origin', 'https://front.example');
    expect(allowed.headers['access-control-allow-origin']).toBe('https://front.example');

    const denied = await request(app).get('/healthz').set('Origin', 'https://evil.example');
    expect(denied.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('echoes a well-formed X-Request-Id header and generates one when absent', async () => {
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });
    const supplied = '3f2b8c1e-9a4d-4c6f-8b7e-2d1c0a5f9e42';
    const echoed = await request(app).get('/healthz').set('X-Request-Id', supplied);
    expect(echoed.headers['x-request-id']).toBe(supplied);

    const generated = await request(app).get('/healthz');
    expect(generated.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('discards a caller-supplied request id that is not a UUID [SEC]', async () => {
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });
    const injected = 'x"{"level":30,"msg":"forged"}';
    const res = await request(app)
      .get('/healthz')
      .set('X-Request-Id', encodeURIComponent(injected));
    const id = res.headers['x-request-id'];
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(id).not.toContain('forged');
  });
});

describe('CSRF origins', () => {
  const TOKEN = 'csrf-origin-test-value';
  const refreshFrom = (app: ReturnType<typeof createApp>, origin: string): request.Test =>
    request(app)
      .post('/api/v1/staff/auth/refresh')
      .set('Origin', origin)
      .set('X-CSRF-Token', TOKEN)
      .set('Cookie', `bp_csrf=${TOKEN}`);

  it('checks Origin against CSRF_ALLOWED_ORIGINS when that list is set', async () => {
    const app = createApp({
      env: { ...env, CORS_ORIGINS: [], CSRF_ALLOWED_ORIGINS: ['https://panel.example'] },
      logger,
      pool,
    });
    expect((await refreshFrom(app, 'https://panel.example')).status).not.toBe(403);
    const blocked = await refreshFrom(app, 'https://evil.example');
    expect(blocked.status).toBe(403);
    expect(errorCode(blocked.body)).toBe('csrf');
  });

  it('falls back to CORS_ORIGINS when CSRF_ALLOWED_ORIGINS is empty', async () => {
    const app = createApp({
      env: { ...env, CORS_ORIGINS: ['https://cors.example'], CSRF_ALLOWED_ORIGINS: [] },
      logger,
      pool,
    });
    expect((await refreshFrom(app, 'https://cors.example')).status).not.toBe(403);
    expect((await refreshFrom(app, 'https://evil.example')).status).toBe(403);
  });
});

describe('request logging', () => {
  it('logs method, url, request id and status code for each request', async () => {
    const lines: string[] = [];
    const capture = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        lines.push(chunk.toString('utf8'));
        callback();
      },
    });
    const captureLogger = createLogger('info', capture);
    const app = createApp({ env: { ...env, CORS_ORIGINS: [] }, logger: captureLogger, pool });

    const supplied = '3f2b8c1e-9a4d-4c6f-8b7e-2d1c0a5f9e42';
    const res = await request(app).get('/healthz').set('X-Request-Id', supplied);
    expect(res.status).toBe(200);

    const records = lines
      .join('')
      .split('\n')
      .filter((line) => line.trim().length > 0)
      .map(
        (line) =>
          JSON.parse(line) as {
            req?: { method: string; url: string; id: string };
            res?: { statusCode: number };
          },
      );
    const withResponse = records.find((record) => record.res !== undefined);
    expect(withResponse?.res?.statusCode).toBe(200);
    expect(withResponse?.req?.method).toBe('GET');
    expect(withResponse?.req?.url).toBe('/healthz');
    expect(withResponse?.req?.id).toBe(supplied);
  });
});
