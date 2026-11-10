import { parseEnv } from './config/env.js';
import { createLogger } from './logger.js';
import { createPool } from './db/pool.js';
import { createApp } from './app.js';
import { consoleStreamOf } from './realtime/console-stream.js';

const env = parseEnv(process.env);
const logger = createLogger(env.LOG_LEVEL);
const pool = createPool(env);
const app = createApp({ env, logger, pool });

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, 'server listening');
});

server.on('upgrade', (req, socket, head) => {
  consoleStreamOf(app).onUpgrade(req, socket, head);
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'shutting down');
  consoleStreamOf(app).close();
  server.close(() => {
    void pool.end().then(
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
