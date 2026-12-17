import express, { Router, type RequestHandler } from 'express';
import type { SigningKey } from '../auth/staff-token.js';
import { issueServiceToken, type ServiceTokenConfig } from '../auth/service-token.service.js';

const INVALID_CLIENT = { error: 'invalid_client' };

/** GET /.well-known/jwks.json (public signing keys) and POST /internal/oauth/token (service tokens). */
export function createKeysRouter(
  keys: ReadonlyArray<SigningKey>,
  tokens: ServiceTokenConfig,
  limit: RequestHandler = (_req, _res, next) => {
    next();
  },
): Router {
  const router = Router();
  const jwks = { keys: keys.map((key) => ({ ...key.publicJwk, use: 'sig', alg: 'ES256' })) };

  router.get('/.well-known/jwks.json', (_req, res) => {
    res.set('Cache-Control', 'public, max-age=300').json(jwks);
  });

  router.post(
    '/internal/oauth/token',
    express.urlencoded({ extended: false, limit: '4kb' }),
    limit,
    async (req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const field = (name: string): string => (typeof body[name] === 'string' ? body[name] : '');
      if (field('grant_type') !== 'client_credentials') {
        res.status(400).json({ error: 'unsupported_grant_type' });
        return;
      }
      const issued = await issueServiceToken(
        field('client_id'),
        field('client_secret'),
        field('scope'),
        tokens,
      );
      if (!issued) {
        res.status(401).json(INVALID_CLIENT);
        return;
      }
      res.set('Cache-Control', 'no-store').json(issued);
    },
  );

  return router;
}
