import {
  createRemoteJWKSet,
  customFetch,
  errors,
  jwtVerify,
  type JWTPayload,
  type JWTVerifyGetKey,
} from 'jose';
import { z } from 'zod';
import {
  OidcUnavailableError,
  type OidcCodeExchange,
  type OidcIdentity,
  type OidcProvider,
} from '../ports/oidc.js';

const DISCOVERY_PATH = '/.well-known/openid-configuration';
const REQUEST_TIMEOUT_MS = 5000;
const SIGNING_ALGORITHMS = ['RS256', 'ES256'];
/** Every id token must carry an expiry, so a token can never be replayed without a limit. */
const REQUIRED_CLAIMS = ['exp'];
const MAX_SUBJECT_LENGTH = 255;
const MAX_EMAIL_LENGTH = 254;

export interface GoogleOidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Sent with the code exchange when set. */
  redirectUri?: string | undefined;
  /** Replaced in unit tests. Defaults to the global fetch. */
  fetch?: typeof fetch;
}

const discoverySchema = z.object({
  issuer: z.string(),
  token_endpoint: z.url(),
  jwks_uri: z.url(),
});

const tokenResponseSchema = z.object({ id_token: z.string().min(1) });

const idTokenSchema = z.object({
  sub: z.string().min(1).max(MAX_SUBJECT_LENGTH),
  email: z.string().min(1).max(MAX_EMAIL_LENGTH),
  email_verified: z.literal(true),
  name: z.string().optional(),
});

interface Endpoints {
  tokenEndpoint: string;
  keys: JWTVerifyGetKey;
}

/** A redirect is an error: the client secret and the code must never follow a Location header. */
function noRedirect(init: RequestInit): RequestInit {
  return { ...init, redirect: 'error' };
}

function unavailable(): never {
  throw new OidcUnavailableError();
}

async function readJson(response: Response): Promise<unknown> {
  return response.json().catch(() => null);
}

function isKeyMismatch(error: unknown): boolean {
  return (
    error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWKSMultipleMatchingKeys
  );
}

/** An unknown key refuses the token. Any other key-set failure means the provider is unavailable. */
function withKeyErrorsClassified(keys: JWTVerifyGetKey): JWTVerifyGetKey {
  return async (header, token) => {
    try {
      return await keys(header, token);
    } catch (error) {
      if (isKeyMismatch(error)) throw error;
      return unavailable();
    }
  };
}

function toIdentity(payload: JWTPayload, nonce: string): OidcIdentity | null {
  if (payload['nonce'] !== nonce) return null;
  const claims = idTokenSchema.safeParse(payload);
  if (!claims.success) return null;
  return {
    subject: claims.data.sub,
    email: claims.data.email,
    name: claims.data.name ?? null,
  };
}

/** Google as an OpenID Connect provider. Network failures and 5xx answers are unavailable, refusals are null. */
export function createGoogleOidcProvider(config: GoogleOidcConfig): OidcProvider {
  const issuer = config.issuer.replace(/\/+$/, '');
  const fetchImpl = config.fetch ?? fetch;
  let endpoints: Endpoints | null = null;

  async function send(url: string, init: RequestInit = {}): Promise<Response> {
    const response = await fetchImpl(url, {
      ...noRedirect(init),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    }).catch(unavailable);
    if (response.status >= 500) return unavailable();
    return response;
  }

  /** The key set reads through the same fetch, with redirects refused as well. */
  const keySetFetch: typeof fetch = (input, init) => fetchImpl(input, noRedirect(init ?? {}));

  async function discover(): Promise<Endpoints> {
    const response = await send(`${issuer}${DISCOVERY_PATH}`);
    const document = discoverySchema.safeParse(await readJson(response));
    if (!response.ok || !document.success || document.data.issuer !== issuer) return unavailable();
    return {
      tokenEndpoint: document.data.token_endpoint,
      keys: withKeyErrorsClassified(
        createRemoteJWKSet(new URL(document.data.jwks_uri), {
          [customFetch]: keySetFetch,
          timeoutDuration: REQUEST_TIMEOUT_MS,
        }),
      ),
    };
  }

  async function currentEndpoints(): Promise<Endpoints> {
    endpoints ??= await discover();
    return endpoints;
  }

  function tokenRequestBody(exchange: OidcCodeExchange): URLSearchParams {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: exchange.code,
      code_verifier: exchange.codeVerifier,
      client_id: config.clientId,
      client_secret: config.clientSecret,
    });
    if (config.redirectUri !== undefined) body.set('redirect_uri', config.redirectUri);
    return body;
  }

  async function exchangeForIdToken(
    exchange: OidcCodeExchange,
    tokenEndpoint: string,
  ): Promise<string | null> {
    const response = await send(tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: tokenRequestBody(exchange),
    });
    if (!response.ok) return null;
    const token = tokenResponseSchema.safeParse(await readJson(response));
    return token.success ? token.data.id_token : null;
  }

  async function verifiedIdentity(
    idToken: string,
    keys: JWTVerifyGetKey,
    nonce: string,
  ): Promise<OidcIdentity | null> {
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(idToken, keys, {
        issuer,
        audience: config.clientId,
        algorithms: SIGNING_ALGORITHMS,
        requiredClaims: REQUIRED_CLAIMS,
      }));
    } catch (error) {
      if (error instanceof OidcUnavailableError) throw error;
      return null;
    }
    return toIdentity(payload, nonce);
  }

  return {
    async exchangeCode(exchange) {
      const { tokenEndpoint, keys } = await currentEndpoints();
      const idToken = await exchangeForIdToken(exchange, tokenEndpoint);
      if (idToken === null) return null;
      return verifiedIdentity(idToken, keys, exchange.nonce);
    },
  };
}

/** The provider settings when all three GOOGLE_* variables are set, else null. */
export function googleOidcConfig(env: {
  GOOGLE_ISSUER?: string | undefined;
  GOOGLE_CLIENT_ID?: string | undefined;
  GOOGLE_CLIENT_SECRET?: string | undefined;
  GOOGLE_REDIRECT_URI?: string | undefined;
}): GoogleOidcConfig | null {
  const { GOOGLE_ISSUER: issuer, GOOGLE_CLIENT_ID: clientId, GOOGLE_CLIENT_SECRET: secret } = env;
  if (issuer === undefined || clientId === undefined || secret === undefined) return null;
  return { issuer, clientId, clientSecret: secret, redirectUri: env.GOOGLE_REDIRECT_URI };
}
