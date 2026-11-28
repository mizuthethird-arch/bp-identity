import { pino, type LevelWithSilent, type Logger } from 'pino';
import type { Writable } from 'node:stream';

const REDACTED = '[REDACTED]';

const redactPaths = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-forwarded-for"]',
  'req.headers["x-real-ip"]',
  'req.headers["x-csrf-token"]',
  'res.headers["set-cookie"]',
  'password',
  'DB_PASSWORD',
  '*.password',
  '*.DB_PASSWORD',
  '*.*.password',
];

export function createLogger(level: LevelWithSilent, destination?: Writable): Logger {
  return pino(
    {
      level,
      redact: { paths: redactPaths, censor: REDACTED },
      timestamp: pino.stdTimeFunctions.isoTime,
    },
    destination,
  );
}

export type AppLogger = Logger;
