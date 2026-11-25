import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { importJWK, SignJWT } from 'jose';
import type { SigningKey } from './staff-token.js';

export interface ServiceClient {
  id: string;
  scopes: string[];
  secret: string;
}

export interface ServiceTokenConfig {
  clients: ServiceClient[];
  keys: ReadonlyArray<SigningKey>;
  activeKid: string;
  issuer: string;
  ttlSeconds: number;
}

export interface IssuedServiceToken {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
}

/** Reads "scheduler=jobs.run exports.write" entries and each client's secret file service_client_secret_<id>. */
export function loadServiceClients(
  entries: ReadonlyArray<string>,
  secretsDir: string,
): ServiceClient[] {
  return entries.map((entry) => {
    const [id = '', scopes = ''] = entry.split('=').map((part) => part.trim());
    const secret = readFileSync(join(secretsDir, `service_client_secret_${id}`), 'utf8').trim();
    return { id, scopes: scopes.split(' ').filter((scope) => scope !== ''), secret };
  });
}

function sameSecret(given: string, expected: string): boolean {
  const a = createHash('sha256').update(given).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

/**
 * OAuth client credentials for service-to-service calls. Answers null when the client, its secret
 * or the scope is not allowed; otherwise a short ES256 token with audience "service".
 */
export async function issueServiceToken(
  clientId: string,
  clientSecret: string,
  scope: string,
  config: ServiceTokenConfig,
  now: Date = new Date(),
): Promise<IssuedServiceToken | null> {
  const client = config.clients.find((candidate) => candidate.id === clientId);
  if (!client || !sameSecret(clientSecret, client.secret)) return null;
  const scopes = scope.split(' ').filter((item) => item !== '');
  if (scopes.length === 0 || !scopes.every((item) => client.scopes.includes(item))) return null;
  const key = config.keys.find((candidate) => candidate.kid === config.activeKid) as SigningKey;
  const iat = Math.floor(now.getTime() / 1000);
  const token = await new SignJWT({ scope: scopes.join(' ') })
    .setProtectedHeader({ alg: 'ES256', kid: key.kid, typ: 'JWT' })
    .setIssuer(config.issuer)
    .setAudience('service')
    .setSubject(client.id)
    .setIssuedAt(iat)
    .setExpirationTime(iat + config.ttlSeconds)
    .sign(await importJWK(key.privateJwk, 'ES256'));
  return { access_token: token, token_type: 'Bearer', expires_in: config.ttlSeconds };
}
