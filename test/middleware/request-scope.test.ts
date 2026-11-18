import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { currentRequestScope } from '../../src/audit/request-scope.js';
import { requestContext } from '../../src/middleware/request-context.js';

// requestContext puts the request id and hashed IP in async-local storage, so an audit row
// written anywhere in the request's handlers carries them without being passed down.

function appWithRequestId(id: string | undefined): express.Express {
  const app = express();
  app.use((req, _res, next) => {
    if (id !== undefined) Object.assign(req, { id });
    next();
  });
  app.get('/scope', requestContext(), async (_req, res) => {
    await Promise.resolve();
    const scope = currentRequestScope();
    res.json({ requestId: scope.requestId, ipHash: scope.ipHash?.toString('hex') ?? null });
  });
  return app;
}

describe('requestContext request scope', () => {
  it('exposes the request id and a 32-byte IP hash to async work in the handler', async () => {
    const res = await request(appWithRequestId('req-scope-1')).get('/scope');
    const body = res.body as { requestId: string; ipHash: string };
    expect(body.requestId).toBe('req-scope-1');
    expect(body.ipHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('exposes a null request id when the request has none', async () => {
    const res = await request(appWithRequestId(undefined)).get('/scope');
    expect(res.body).toMatchObject({ requestId: null });
  });

  it('is empty outside a request', () => {
    expect(currentRequestScope()).toEqual({ requestId: null, ipHash: null });
  });
});
