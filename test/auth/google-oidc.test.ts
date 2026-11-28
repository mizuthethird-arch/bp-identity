import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';
import { createGoogleOidcProvider, googleOidcConfig } from '../../src/auth/google-oidc.js';
import { OidcUnavailableError } from '../../src/ports/oidc.js';

const ISSUER = 'https://accounts.example.test';
const CLIENT_ID = 'client-id.apps.example.test';
const CLIENT_SECRET = 'client-secret-value';
const NONCE = 'nonce-for-this-request';
const KID = 'provider-key-1';
const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
const TOKEN_URL = `${ISSUER}/token`;
const JWKS_URL = `${ISSUER}/jwks`;

const keys = await generateKeyPair('ES256');
const publicJwk: JWK = { ...(await exportJWK(keys.publicKey)), kid: KID, alg: 'ES256', use: 'sig' };

const DEFAULT_CLAIMS = {
  iss: ISSUER,
  aud: CLIENT_ID,
  sub: 'subject-1',
  email: 'ana@example.test',
  email_verified: true,
  nonce: NONCE,
  name: 'Ana Test',
};

type Responder = () => Response | Promise<Response>;
type FetchInput = Parameters<typeof fetch>[0];

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function discoveryDocument(): Record<string, string> {
  return { issuer: ISSUER, token_endpoint: TOKEN_URL, jwks_uri: JWKS_URL };
}

async function idTokenFor(claims: Record<string, unknown> = {}, kid = KID): Promise<string> {
  return new SignJWT({ ...DEFAULT_CLAIMS, ...claims })
    .setProtectedHeader({ alg: 'ES256', kid })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(keys.privateKey);
}

/** A fetch that answers by exact URL and records every call. An unrouted URL is a network failure. */
function fakeFetch(routes: Record<string, Responder>): { fetch: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const fetchImpl = (input: FetchInput): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push(url);
    const responder = routes[url];
    if (responder === undefined) return Promise.reject(new TypeError('fetch failed'));
    return Promise.resolve().then(responder);
  };
  return { fetch: fetchImpl, calls };
}

function providerWith(
  routes: Partial<Record<'discovery' | 'token' | 'jwks', Responder>>,
  issuer = ISSUER,
): {
  exchange: (
    code?: string,
  ) => ReturnType<ReturnType<typeof createGoogleOidcProvider>['exchangeCode']>;
  calls: string[];
} {
  const fake = fakeFetch({
    [DISCOVERY_URL]: routes.discovery ?? (() => jsonResponse(200, discoveryDocument())),
    [TOKEN_URL]: routes.token ?? (() => jsonResponse(200, { id_token: 'unused' })),
    [JWKS_URL]: routes.jwks ?? (() => jsonResponse(200, { keys: [publicJwk] })),
  });
  const provider = createGoogleOidcProvider({
    issuer,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    fetch: fake.fetch,
  });
  return {
    exchange: () =>
      provider.exchangeCode({ code: 'code-1', codeVerifier: 'v'.repeat(43), nonce: NONCE }),
    calls: fake.calls,
  };
}

function tokenAnswer(idToken: string): Responder {
  return () => jsonResponse(200, { id_token: idToken });
}

describe('createGoogleOidcProvider, successful exchange', () => {
  it('returns the verified identity of the id token', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor()) });

    expect(await provider.exchange()).toEqual({
      subject: 'subject-1',
      email: 'ana@example.test',
      name: 'Ana Test',
    });
  });

  it('answers a null name when the provider reports none', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor({ name: undefined })) });

    expect((await provider.exchange())?.name).toBeNull();
  });

  it('sends the code, the PKCE verifier and the client credentials in the form body', async () => {
    const seen: string[] = [];
    const fake = fakeFetch({
      [DISCOVERY_URL]: () => jsonResponse(200, discoveryDocument()),
      [TOKEN_URL]: async () => jsonResponse(200, { id_token: await idTokenFor() }),
      [JWKS_URL]: () => jsonResponse(200, { keys: [publicJwk] }),
    });
    const originalFetch = fake.fetch;
    const recording = (async (input: FetchInput, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url === TOKEN_URL && init?.body instanceof URLSearchParams) {
        seen.push(init.body.toString());
      }
      return originalFetch(input, init);
    }) as typeof fetch;
    const provider = createGoogleOidcProvider({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      fetch: recording,
    });

    await provider.exchangeCode({ code: 'the-code', codeVerifier: 'v'.repeat(43), nonce: NONCE });

    const form = new URLSearchParams(seen[0]);
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(form.get('code')).toBe('the-code');
    expect(form.get('code_verifier')).toBe('v'.repeat(43));
    expect(form.get('client_id')).toBe(CLIENT_ID);
    expect(form.get('client_secret')).toBe(CLIENT_SECRET);
  });

  it('reads the discovery document once for many exchanges', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor()) });

    await provider.exchange();
    await provider.exchange();

    expect(provider.calls.filter((url) => url === DISCOVERY_URL)).toHaveLength(1);
  });

  it('reads the discovery document of an issuer configured with a trailing slash', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor()) }, `${ISSUER}/`);

    await provider.exchange();

    expect(provider.calls[0]).toBe(DISCOVERY_URL);
  });
});

describe('createGoogleOidcProvider, provider unavailable', () => {
  it('is unavailable when discovery cannot be reached', async () => {
    const provider = providerWith({
      discovery: () => Promise.reject(new TypeError('fetch failed')),
    });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });

  it.each([
    ['a server error', () => jsonResponse(500, {})],
    ['a client error', () => jsonResponse(404, {})],
    ['a body that is not JSON', () => new Response('<html>', { status: 200 })],
    [
      'another issuer',
      () => jsonResponse(200, { ...discoveryDocument(), issuer: 'https://evil.example' }),
    ],
    ['no token endpoint', () => jsonResponse(200, { issuer: ISSUER, jwks_uri: JWKS_URL })],
  ])('is unavailable when discovery answers %s', async (_label, discovery) => {
    const provider = providerWith({ discovery });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });

  it('is unavailable when the token endpoint times out or cannot be reached', async () => {
    const provider = providerWith({
      token: () => Promise.reject(new DOMException('timed out', 'TimeoutError')),
    });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });

  it('is unavailable when the token endpoint answers a server error', async () => {
    const provider = providerWith({ token: () => jsonResponse(503, {}) });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });

  it('is unavailable when the key set answers a server error', async () => {
    const provider = providerWith({
      token: tokenAnswer(await idTokenFor()),
      jwks: () => jsonResponse(500, {}),
    });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });

  it('is unavailable when the key set cannot be reached', async () => {
    const provider = providerWith({
      token: tokenAnswer(await idTokenFor()),
      jwks: () => Promise.reject(new TypeError('fetch failed')),
    });

    await expect(provider.exchange()).rejects.toBeInstanceOf(OidcUnavailableError);
  });
});

describe('createGoogleOidcProvider, refused exchanges', () => {
  it('answers null when the provider refuses the code', async () => {
    const provider = providerWith({ token: () => jsonResponse(400, { error: 'invalid_grant' }) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null when the token answer carries no id token', async () => {
    const provider = providerWith({ token: () => jsonResponse(200, { access_token: 'x' }) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null when the token answer is not JSON', async () => {
    const provider = providerWith({ token: () => new Response('ok', { status: 200 }) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null for an unsigned token', async () => {
    const payload = Buffer.from(JSON.stringify(DEFAULT_CLAIMS)).toString('base64url');
    const unsigned = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${payload}.`;
    const provider = providerWith({ token: tokenAnswer(unsigned) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null for a token signed with a key the provider does not publish', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor({}, 'unknown-key')) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null when the nonce is missing from the token', async () => {
    const provider = providerWith({ token: tokenAnswer(await idTokenFor({ nonce: undefined })) });

    expect(await provider.exchange()).toBeNull();
  });

  it('answers null when the subject is empty or longer than the column allows', async () => {
    const empty = providerWith({ token: tokenAnswer(await idTokenFor({ sub: '' })) });
    const long = providerWith({ token: tokenAnswer(await idTokenFor({ sub: 's'.repeat(256) })) });

    expect(await empty.exchange()).toBeNull();
    expect(await long.exchange()).toBeNull();
  });

  it('answers null when the email is absent or not verified', async () => {
    const missing = providerWith({ token: tokenAnswer(await idTokenFor({ email: undefined })) });
    const unverified = providerWith({
      token: tokenAnswer(await idTokenFor({ email_verified: false })),
    });

    expect(await missing.exchange()).toBeNull();
    expect(await unverified.exchange()).toBeNull();
  });
});

describe('googleOidcConfig', () => {
  it('answers the provider settings only when all three variables are set', () => {
    const all = {
      GOOGLE_ISSUER: ISSUER,
      GOOGLE_CLIENT_ID: CLIENT_ID,
      GOOGLE_CLIENT_SECRET: CLIENT_SECRET,
    };

    expect(googleOidcConfig(all)).toEqual({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
    });
    expect(googleOidcConfig({ ...all, GOOGLE_ISSUER: undefined })).toBeNull();
    expect(googleOidcConfig({ ...all, GOOGLE_CLIENT_ID: undefined })).toBeNull();
    expect(googleOidcConfig({ ...all, GOOGLE_CLIENT_SECRET: undefined })).toBeNull();
    expect(googleOidcConfig({})).toBeNull();
  });
});
