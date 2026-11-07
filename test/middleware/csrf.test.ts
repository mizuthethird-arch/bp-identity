import express, { type Express } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { csrfProtection } from '../../src/middleware/csrf.js';
import { parseCookies } from '../../src/middleware/cookies.js';

const ORIGIN = 'https://panel.example';
const COOKIE = 'csrf_token';
const TOKEN = 'a1b2c3d4e5f6';

function buildApp(allowedOrigins: ReadonlyArray<string> = [ORIGIN]): Express {
  const app = express();
  app.use(express.json());
  app.use(csrfProtection({ allowedOrigins, csrfCookieName: COOKIE }));
  app.all('/resource', (_req, res) => {
    res.status(200).json({ ok: true });
  });
  return app;
}

type Method = 'get' | 'head' | 'options' | 'post' | 'put' | 'patch' | 'delete';

function send(app: Express, method: Method): request.Test {
  return request(app)[method]('/resource');
}

function validPost(app: Express): request.Test {
  return request(app)
    .post('/resource')
    .set('Origin', ORIGIN)
    .set('Cookie', `${COOKIE}=${TOKEN}`)
    .set('X-CSRF-Token', TOKEN);
}

describe('csrfProtection', () => {
  it.each<Method>(['get', 'head', 'options'])(
    'lets safe method %s pass without any checks',
    async (method) => {
      const res = await send(buildApp(), method).set('Origin', 'https://evil.example');
      expect(res.status).not.toBe(403);
    },
  );

  it('passes POST with allowed Origin and matching cookie and header', async () => {
    const res = await validPost(buildApp());
    expect(res.status).toBe(200);
  });

  it.each<Method>(['put', 'patch', 'delete'])('guards %s as well', async (method) => {
    const app = buildApp();
    const allowed = await send(app, method)
      .set('Origin', ORIGIN)
      .set('Cookie', `${COOKIE}=${TOKEN}`)
      .set('X-CSRF-Token', TOKEN);
    expect(allowed.status).toBe(200);

    const blocked = await send(app, method);
    expect(blocked.status).toBe(403);
  });

  it('rejects a disallowed Origin with 403', async () => {
    const res = await validPost(buildApp()).set('Origin', 'https://evil.example');
    expect(res.status).toBe(403);
  });

  it('rejects an Origin with a trailing slash (exact match only)', async () => {
    const res = await validPost(buildApp()).set('Origin', `${ORIGIN}/`);
    expect(res.status).toBe(403);
  });

  it('rejects the opaque "null" origin even when listed', async () => {
    const res = await validPost(buildApp(['null'])).set('Origin', 'null');
    expect(res.status).toBe(403);
  });

  it('accepts a request with no Origin but an allowed Referer origin', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Referer', `${ORIGIN}/panel/settings?tab=1`)
      .set('Cookie', `${COOKIE}=${TOKEN}`)
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(200);
  });

  it('rejects a request with a disallowed Referer origin and no Origin', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Referer', 'https://evil.example/page')
      .set('Cookie', `${COOKIE}=${TOKEN}`)
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(403);
  });

  it('rejects when neither Origin nor Referer is present', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Cookie', `${COOKIE}=${TOKEN}`)
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(403);
  });

  it('rejects a malformed Referer without throwing', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Referer', 'not a url ::: %%')
      .set('Cookie', `${COOKIE}=${TOKEN}`)
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: { code: 'csrf', message: 'Request blocked' } });
  });

  it('rejects when the X-CSRF-Token header is missing', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Origin', ORIGIN)
      .set('Cookie', `${COOKIE}=${TOKEN}`);
    expect(res.status).toBe(403);
  });

  it('rejects when the X-CSRF-Token header is empty', async () => {
    const res = await validPost(buildApp()).set('X-CSRF-Token', '');
    expect(res.status).toBe(403);
  });

  it('rejects when the csrf cookie is missing', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Origin', ORIGIN)
      .set('Cookie', 'other=1')
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(403);
  });

  it('rejects when the csrf cookie is empty', async () => {
    const res = await request(buildApp())
      .post('/resource')
      .set('Origin', ORIGIN)
      .set('Cookie', `${COOKIE}=`)
      .set('X-CSRF-Token', TOKEN);
    expect(res.status).toBe(403);
  });

  it('rejects a mismatched header value of the same length', async () => {
    const res = await validPost(buildApp()).set('X-CSRF-Token', 'z1b2c3d4e5f6');
    expect(res.status).toBe(403);
  });

  it('rejects a header whose length differs from the cookie', async () => {
    const res = await validPost(buildApp()).set('X-CSRF-Token', `${TOKEN}extra`);
    expect(res.status).toBe(403);
  });

  it('finds the csrf cookie among several cookies and handles values containing "="', async () => {
    const value = 'dGVzdA==abc=';
    const res = await request(buildApp())
      .post('/resource')
      .set('Origin', ORIGIN)
      .set('Cookie', `sid=xyz; ${COOKIE}=${value}; theme=dark`)
      .set('X-CSRF-Token', value);
    expect(res.status).toBe(200);
  });

  it('never leaks the failed check in the 403 body [SEC]', async () => {
    const app = buildApp();
    const attempts = [
      request(app).post('/resource'),
      request(app).post('/resource').set('Origin', 'https://evil.example'),
      request(app).post('/resource').set('Origin', ORIGIN),
      validPost(app).set('X-CSRF-Token', 'wrong-value-x'),
    ];
    for (const attempt of attempts) {
      const res = await attempt;
      expect(res.status).toBe(403);
      expect(res.body).toEqual({ error: { code: 'csrf', message: 'Request blocked' } });
      expect(res.text).not.toMatch(/origin|token|cookie/i);
    }
  });
});

describe('parseCookies', () => {
  it('returns an empty map when the header is absent', () => {
    expect(parseCookies(undefined).size).toBe(0);
  });

  it('parses multiple cookies and splits each pair on the first "="', () => {
    const cookies = parseCookies('a=1; b=two=2; c=x==');
    expect(cookies.get('a')).toBe('1');
    expect(cookies.get('b')).toBe('two=2');
    expect(cookies.get('c')).toBe('x==');
  });

  it('ignores pairs without "=" and pairs with an empty name', () => {
    const cookies = parseCookies('novalue; =orphan; ok=yes');
    expect(cookies.has('novalue')).toBe(false);
    expect(cookies.has('')).toBe(false);
    expect(cookies.get('ok')).toBe('yes');
  });

  it('keeps the first occurrence of a duplicate name', () => {
    expect(parseCookies('k=first; k=second').get('k')).toBe('first');
  });

  it('strips one pair of surrounding double quotes only', () => {
    const cookies = parseCookies('q="quoted"; half="open; plain=val');
    expect(cookies.get('q')).toBe('quoted');
    expect(cookies.get('half')).toBe('"open');
    expect(cookies.get('plain')).toBe('val');
  });

  it('treats a lone quote character as a plain value', () => {
    expect(parseCookies('lone="').get('lone')).toBe('"');
  });

  it('keeps attacker-controlled names such as __proto__ as ordinary keys', () => {
    const cookies = parseCookies('__proto__=x');
    expect(cookies.get('__proto__')).toBe('x');
    expect(Object.prototype).not.toHaveProperty('x');
  });

  it('does not throw on unusual input', () => {
    expect(() => parseCookies(';;;===;')).not.toThrow();
  });
});
