import { generateKeyPairSync, randomBytes } from 'node:crypto';
import startContainers from '@barpraza/testing/global-setup';
import { createConnection } from 'mysql2/promise';

const DATABASE = 'identity_test';

function signingKeys(kid: string): string {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return JSON.stringify([{ ...privateKey.export({ format: 'jwk' }), kid }]);
}

/** Starts MySQL (and RabbitMQ) once for the run, creates the identity test database and sets the env every suite reads. */
export default async function setup(): Promise<() => Promise<void>> {
  const stop = await startContainers();
  const host = process.env['BP_TEST_MYSQL_HOST'] ?? '';
  const port = Number(process.env['BP_TEST_MYSQL_PORT']);
  const password = process.env['BP_TEST_MYSQL_ROOT_PASSWORD'] ?? '';
  const admin = await createConnection({ host, port, user: 'root', password });
  await admin.query(`CREATE DATABASE IF NOT EXISTS \`${DATABASE}\``);
  await admin.end();
  Object.assign(process.env, {
    NODE_ENV: 'test',
    DB_HOST: host,
    DB_PORT: String(port),
    DB_NAME: DATABASE,
    DB_USER: 'root',
    DB_PASSWORD: password,
    JWT_SIGNING_KEYS: signingKeys('test-kid'),
    JWT_ACTIVE_KID: 'test-kid',
    MAGIC_LINK_CODE_PEPPER: randomBytes(32).toString('base64url'),
    MFA_SECRET_KEY: randomBytes(32).toString('base64url'),
    CORS_ORIGINS: 'http://127.0.0.1:5173,http://localhost:5173',
    CSRF_ALLOWED_ORIGINS: '',
    COOKIE_SECURE: 'true',
    COOKIE_NAME_PREFIX: '',
    PANEL_URL: 'http://127.0.0.1:5283',
    TRUST_PROXY: '1',
    OWNER_FACTOR_EXEMPT: '@example.com,@security.test',
  });
  return stop;
}
