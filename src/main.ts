import {
  createBroker,
  createPool,
  createRelay,
  createSessionDenylist,
} from '@barpraza/service-kit';
import { parseEnv } from './config/env.js';
import { createLogger } from './logger.js';
import { createApp } from './app.js';
import { startDailyJob } from './jobs/daily-job.js';
import { forgetFormerStaff, forgetOldAccess } from './jobs/retention.js';
import { Redis } from 'ioredis';
import { createMemoryStore, createValkeyStore } from './middleware/rate-limit.js';
import { loadServiceClients } from './auth/service-token.service.js';

const env = parseEnv(process.env);
const logger = createLogger(env.LOG_LEVEL);
const pool = createPool(env);
const serviceClients = loadServiceClients(
  env.SERVICE_CLIENT_SCOPES,
  env.SERVICE_CLIENT_SECRETS_DIR,
);
const valkey = env.VALKEY_URL ? new Redis(env.VALKEY_URL) : undefined;
const rateLimitStore = valkey ? createValkeyStore(valkey) : createMemoryStore();
const app = createApp({
  env,
  logger,
  pool,
  serviceClients,
  rateLimitStore,
  ...(valkey ? { denylist: createSessionDenylist(valkey) } : {}),
});
const broker = env.RABBITMQ_URL ? createBroker(env.RABBITMQ_URL) : undefined;
const relay = broker
  ? createRelay({
      pool,
      broker,
      onError: (error) => {
        logger.error({ err: error }, 'outbox relay failed');
      },
    })
  : undefined;
relay?.start();
const retention = startDailyJob({
  name: 'retention',
  isOn: env.RETENTION === 'on',
  logger,
  run: async () => ({
    ...(await forgetOldAccess(pool)),
    ...(await forgetFormerStaff(pool, env.STAFF_NAME_RETENTION_YEARS)),
  }),
});

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, 'server listening');
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'shutting down');
  server.close(() => {
    void Promise.all([retention.stop(), relay?.stop(), broker?.close()])
      .then(() => pool.end())
      .then(
        () => process.exit(0),
        () => process.exit(1),
      );
  });
}

process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
process.on('SIGINT', () => {
  shutdown('SIGINT');
});
