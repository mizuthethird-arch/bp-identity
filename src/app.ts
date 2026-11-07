import express, { type Express } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { pinoHttp } from 'pino-http';
import type { Env } from './config/env.js';
import type { AppLogger } from './logger.js';
import type { DbPool } from './db/pool.js';
import { pingDb } from './db/pool.js';
import { errorHandler, notFoundHandler } from './middleware/error-handler.js';
import { createLoginRouter } from './routes/staff-auth.js';
import { createSessionService } from './auth/session.service.js';
import { createAuditLogger } from './audit/audit-logger.js';

export interface AppDeps {
  env: Env;
  logger: AppLogger;
  pool: DbPool;
}

interface SerializedRequestInput {
  method: string;
  url: string;
  id: string | number | object;
}

interface SerializedResponseInput {
  statusCode: number;
}

const HEX_UUID = /^[0-9a-f-]{36}$/i;

function isSafeRequestId(value: unknown): value is string {
  return typeof value === 'string' && HEX_UUID.test(value);
}

export function createApp({ env, logger, pool }: AppDeps): Express {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(
    pinoHttp({
      logger,
      genReqId: (req: IncomingMessage, res: ServerResponse): string => {
        const incoming: unknown = req.headers['x-request-id'];
        const id = isSafeRequestId(incoming) ? incoming : randomUUID();
        res.setHeader('X-Request-Id', id);
        return id;
      },
      serializers: {
        req: (req: SerializedRequestInput) => ({ method: req.method, url: req.url, id: req.id }),
        res: (res: SerializedResponseInput) => ({ statusCode: res.statusCode }),
      },
    }),
  );

  app.use(helmet());

  const allowedOrigins = env.CORS_ORIGINS;
  app.use(
    cors({
      origin: (origin, callback) => {
        if (origin === undefined || allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(null, false);
      },
      credentials: true,
    }),
  );

  app.use(express.json({ limit: '100kb' }));

  app.get('/healthz', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  app.get('/readyz', async (_req, res) => {
    const ready = await pingDb(pool);
    res.status(ready ? 200 : 503).json({ status: ready ? 'ready' : 'unavailable' });
  });

  app.get('/api/health-check', async (_req, res) => {
    const ready = await pingDb(pool);
    res
      .status(ready ? 200 : 503)
      .json(
        ready ? { status: 'ok', database: 'ok' } : { status: 'degraded', database: 'unavailable' },
      );
  });

  app.use(
    createLoginRouter({
      pool,
      sessions: createSessionService({ pool, jwtSecret: env.JWT_SECRET }),
      audit: createAuditLogger(logger),
    }),
  );

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
