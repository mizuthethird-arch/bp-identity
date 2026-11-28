import { createHash, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';

const DISCOVERY_PATH = '/.well-known/openid-configuration';
const JWKS_PATH = '/jwks';
const TOKEN_PATH = '/token';
const CLIENT_ID = 'bp-test-client.apps.example';
const CLIENT_SECRET = 'bp-test-client-secret';
const KEY_ID = 'fake-oidc-key';
const ID_TOKEN_LIFETIME_SECONDS = 300;

export interface IdTokenClaims {
  iss?: string | undefined;
  aud?: string | undefined;
  sub?: string | undefined;
  email?: string | undefined;
  email_verified?: boolean | undefined;
  nonce?: string | undefined;
  exp?: number | undefined;
  name?: string | undefined;
}

export interface AuthorizeOptions {
  claims?: IdTokenClaims;
  /** Signs the id token with a key that the JWKS does not publish. */
  foreignKey?: boolean;
}

export interface Authorization {
  code: string;
  codeVerifier: string;
}

export interface FakeOidc {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  authorize(options?: AuthorizeOptions): Authorization;
  close(): Promise<void>;
}

interface PendingCode {
  codeChallenge: string;
  claims: IdTokenClaims;
  foreignKey: boolean;
}

function challengeOf(verifier: string): string {
  return createHash('sha256').update(verifier, 'utf8').digest('base64url');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Starts an OpenID Connect provider on a random loopback port. Authorization codes are
 * single use and bound to a PKCE S256 challenge; the id token claims are chosen per code.
 */
export async function startFakeOidc(): Promise<FakeOidc> {
  const signingKeys = await generateKeyPair('ES256');
  const foreignKeys = await generateKeyPair('ES256');
  const publicJwk: JWK = {
    ...(await exportJWK(signingKeys.publicKey)),
    kid: KEY_ID,
    alg: 'ES256',
    use: 'sig',
  };
  const pending = new Map<string, PendingCode>();
  let issuer = '';

  async function signIdToken(claims: IdTokenClaims, foreignKey: boolean): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {
      iss: issuer,
      aud: CLIENT_ID,
      iat: now,
      exp: now + ID_TOKEN_LIFETIME_SECONDS,
      ...claims,
    };
    const key = foreignKey ? foreignKeys.privateKey : signingKeys.privateKey;
    return new SignJWT(payload).setProtectedHeader({ alg: 'ES256', kid: KEY_ID }).sign(key);
  }

  async function exchange(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const form = new URLSearchParams(await readBody(req));
    const code = form.get('code') ?? '';
    const pendingCode = pending.get(code);
    pending.delete(code);
    const verifier = form.get('code_verifier') ?? '';
    if (
      form.get('grant_type') !== 'authorization_code' ||
      pendingCode === undefined ||
      challengeOf(verifier) !== pendingCode.codeChallenge
    ) {
      sendJson(res, 400, { error: 'invalid_grant' });
      return;
    }
    sendJson(res, 200, {
      id_token: await signIdToken(pendingCode.claims, pendingCode.foreignKey),
      access_token: randomBytes(16).toString('base64url'),
      token_type: 'Bearer',
      expires_in: 3600,
    });
  }

  const server = createServer((req, res) => {
    if (req.method === 'GET' && req.url === DISCOVERY_PATH) {
      sendJson(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/o/oauth2/v2/auth`,
        token_endpoint: `${issuer}${TOKEN_PATH}`,
        jwks_uri: `${issuer}${JWKS_PATH}`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['ES256'],
        code_challenge_methods_supported: ['S256'],
      });
      return;
    }
    if (req.method === 'GET' && req.url === JWKS_PATH) {
      sendJson(res, 200, { keys: [publicJwk] });
      return;
    }
    if (req.method === 'POST' && req.url === TOKEN_PATH) {
      exchange(req, res).catch((error: unknown) => {
        sendJson(res, 500, { error: String(error) });
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('fake OIDC provider did not bind a port');
  }
  issuer = `http://127.0.0.1:${String(address.port)}`;

  return {
    issuer,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    authorize(options: AuthorizeOptions = {}): Authorization {
      const codeVerifier = randomBytes(48).toString('base64url');
      const code = randomBytes(24).toString('base64url');
      pending.set(code, {
        codeChallenge: challengeOf(codeVerifier),
        claims: options.claims ?? {},
        foreignKey: options.foreignKey === true,
      });
      return { code, codeVerifier };
    },
    close(): Promise<void> {
      if (!server.listening) return Promise.resolve();
      return new Promise<void>((resolve, reject) => {
        server.close((error) => {
          if (error) reject(error);
          else resolve();
        });
      });
    },
  };
}
