import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';

interface ClientOverrides {
  origin?: string;
  challenge?: string;
}

const sha256 = (data: Buffer | string): Buffer => createHash('sha256').update(data).digest();
const USER_PRESENT_AND_VERIFIED = 0x05;
const HAS_CREDENTIAL = 0x40;

interface PasskeyResponse {
  id: string;
  rawId: string;
  type: string;
  clientExtensionResults: object;
  response: Record<string, string>;
}

export interface CreateOptions {
  challenge: string;
  rp: { id: string };
}

export interface GetOptions {
  challenge: string;
  rpId?: string;
}

export interface Authenticator {
  id: string;
  create(options: CreateOptions, overrides?: ClientOverrides): PasskeyResponse;
  get(options: GetOptions, overrides?: ClientOverrides): PasskeyResponse;
}

/** A software passkey: makes the same signed responses as a phone or a security key. */
export function createAuthenticator(
  origin: string,
  flags = USER_PRESENT_AND_VERIFIED,
): Authenticator {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = randomBytes(32);
  const id = credentialId.toString('base64url');
  let counter = 0;

  function authData(rpId: string, extra: Buffer): Buffer {
    const head = Buffer.alloc(5);
    head.writeUInt8(flags | (extra.length > 0 ? HAS_CREDENTIAL : 0), 0);
    head.writeUInt32BE(counter, 1);
    return Buffer.concat([sha256(rpId), head, extra]);
  }

  function clientData(type: string, challenge: string, overrides: ClientOverrides): Buffer {
    return Buffer.from(
      JSON.stringify({ type, challenge, origin, crossOrigin: false, ...overrides }),
    );
  }

  return {
    id,
    create(options, overrides = {}) {
      const cose = new Map<number, number | Uint8Array<ArrayBuffer>>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, new Uint8Array(Buffer.from(String(jwk.x), 'base64url'))],
        [-3, new Uint8Array(Buffer.from(String(jwk.y), 'base64url'))],
      ]);
      const length = Buffer.alloc(2);
      length.writeUInt16BE(credentialId.length);
      const credential = Buffer.concat([
        Buffer.alloc(16),
        length,
        credentialId,
        isoCBOR.encode(cose),
      ]);
      const attestation = new Map<string, unknown>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', new Uint8Array(authData(options.rp.id, credential))],
      ]);
      return {
        id,
        rawId: id,
        type: 'public-key',
        clientExtensionResults: {},
        response: {
          clientDataJSON: clientData('webauthn.create', options.challenge, overrides).toString(
            'base64url',
          ),
          attestationObject: Buffer.from(
            isoCBOR.encode(attestation as Parameters<typeof isoCBOR.encode>[0]),
          ).toString('base64url'),
        },
      };
    },
    get(options, overrides = {}) {
      counter += 1;
      const data = authData(String(options.rpId), Buffer.alloc(0));
      const client = clientData('webauthn.get', options.challenge, overrides);
      const signature = sign('sha256', Buffer.concat([data, sha256(client)]), privateKey);
      return {
        id,
        rawId: id,
        type: 'public-key',
        clientExtensionResults: {},
        response: {
          clientDataJSON: client.toString('base64url'),
          authenticatorData: data.toString('base64url'),
          signature: signature.toString('base64url'),
        },
      };
    },
  };
}
