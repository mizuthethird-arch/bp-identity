import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';
import { createGoogleOidcProvider, googleOidcConfig } from '../../src/auth/google-oidc.js';
import { OidcUnavailableError } from '../../src/ports/oidc.js';

const ISSUER = 'https://accounts.example.test';
const CLIENT_ID = 'client-id.apps.example.test';
const CLIENT_SECRET = 'client-secret-value';
const REDIRECT_URI = 'https://identity.example.test/api/v1/auth/google/callback';
const NONCE = 'nonce-for-this-request';
const KID = 'provider-key-1';
const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
const TOKEN_URL = `${ISSUER}/token`;
const JWKS_URL = `${ISSUER}/jwks`;

const keys = await generateKeyPair('ES256');
const publicJwk: JWK = { ...(await exportJWK(keys.publicKey)), kid: KID, alg: 'ES256', use: 'sig' };

type FetchInput = Parameters<typeof fetch>[0];
interface SeenRequest {
  url: string;
  init: RequestInit | undefined;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function discoveryDocument(): Record<string, string> {
  return { issuer: ISSUER, token_endpoint: TOKEN_URL, jwks_uri: JWKS_URL };
}

/** An id token with every claim the provider checks, except the ones a test leaves out. */
async function idToken(options: { withExpiry: boolean }): Promise<string> {
  const signer = new SignJWT({
    iss: ISSUER,
    aud: CLIENT_ID,
    sub: 'subject-1',
    email: 'ana@example.test',
    email_verified: true,
    nonce: NONCE,
  }).setProtectedHeader({ alg: 'ES256', kid: KID });
  if (options.withExpiry) signer.setExpirationTime('5m');
  return signer.setIssuedAt().sign(keys.privateKey);
}

/** A fetch that answers each known URL and records every request it receives. */
function recordingFetch(answers: Record<string, () => Response | Promise<Response>>): {
  fetch: typeof fetch;
  requests: SeenRequest[];
} {
  const requests: SeenRequest[] = [];
  const fetchImpl = (input: FetchInput, init?: RequestInit): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input);
    requests.push({ url, init });
    const answer = answers[url];
    if (answer === undefined) return Promise.reject(new TypeError('fetch failed'));
    return Promise.resolve().then(answer);
  };
  return { fetch: fetchImpl, requests };
}

async function standardAnswers(withExpiry = true): Promise<Record<string, () => Response>> {
  const token = await idToken({ withExpiry });
  return {
    [DISCOVERY_URL]: () => jsonResponse(200, discoveryDocument()),
    [TOKEN_URL]: () => jsonResponse(200, { id_token: token }),
    [JWKS_URL]: () => jsonResponse(200, { keys: [publicJwk] }),
  };
}

function exchangeOnce(
  fetchImpl: typeof fetch,
  redirectUri?: string,
): ReturnType<ReturnType<typeof createGoogleOidcProvider>['exchangeCode']> {
  const provider = createGoogleOidcProvider({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri,
    fetch: fetchImpl,
  });
  return provider.exchangeCode({ code: 'code-1', codeVerifier: 'v'.repeat(43), nonce: NONCE });
}

describe('createGoogleOidcProvider, id token expiry', () => {
  it('refuses an id token that carries no exp claim', async () => {
    const fake = recordingFetch(await standardAnswers(false));

    expect(await exchangeOnce(fake.fetch)).toBeNull();
  });

  it('still accepts an id token that carries an exp claim', async () => {
    const fake = recordingFetch(await standardAnswers(true));

    expect(await exchangeOnce(fake.fetch)).toEqual({
      subject: 'subject-1',
      email: 'ana@example.test',
      name: null,
    });
  });
});

describe('createGoogleOidcProvider, redirects are never followed', () => {
  it('asks every request for the discovery document, the token and the key set to error on a redirect', async () => {
    const fake = recordingFetch(await standardAnswers());

    await exchangeOnce(fake.fetch);

    expect(fake.requests.map((request) => request.url)).toEqual([
      DISCOVERY_URL,
      TOKEN_URL,
      JWKS_URL,
    ]);
    for (const request of fake.requests) {
      expect(request.init?.redirect, request.url).toBe('error');
    }
  });

  it('reports the provider unavailable when a request is refused as a redirect', async () => {
    const redirected = (input: FetchInput, init?: RequestInit): Promise<Response> => {
      const url = input instanceof Request ? input.url : String(input);
      if (url === DISCOVERY_URL) return Promise.resolve(jsonResponse(200, discoveryDocument()));
      if (init?.redirect === 'error') return Promise.reject(new TypeError('redirect refused'));
      return Promise.reject(new Error('unexpected request'));
    };

    await expect(exchangeOnce(redirected)).rejects.toBeInstanceOf(OidcUnavailableError);
  });
});

describe('createGoogleOidcProvider, redirect_uri in the token request', () => {
  it('sends the configured redirect_uri with the code exchange', async () => {
    const fake = recordingFetch(await standardAnswers());

    await exchangeOnce(fake.fetch, REDIRECT_URI);

    const tokenRequest = fake.requests.find((request) => request.url === TOKEN_URL);
    const body = tokenRequest?.init?.body;
    expect(body).toBeInstanceOf(URLSearchParams);
    expect((body as URLSearchParams).get('redirect_uri')).toBe(REDIRECT_URI);
  });

  it('omits redirect_uri from the code exchange when none is configured', async () => {
    const fake = recordingFetch(await standardAnswers());

    await exchangeOnce(fake.fetch);

    const tokenRequest = fake.requests.find((request) => request.url === TOKEN_URL);
    expect((tokenRequest?.init?.body as URLSearchParams).has('redirect_uri')).toBe(false);
  });
});

describe('googleOidcConfig, redirect URI', () => {
  const all = {
    GOOGLE_ISSUER: ISSUER,
    GOOGLE_CLIENT_ID: CLIENT_ID,
    GOOGLE_CLIENT_SECRET: CLIENT_SECRET,
  };

  it('passes GOOGLE_REDIRECT_URI on to the provider settings', () => {
    expect(googleOidcConfig({ ...all, GOOGLE_REDIRECT_URI: REDIRECT_URI })).toEqual({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      redirectUri: REDIRECT_URI,
    });
  });

  it('leaves the redirect URI unset when GOOGLE_REDIRECT_URI is not set', () => {
    expect(googleOidcConfig(all)?.redirectUri).toBeUndefined();
  });
});
