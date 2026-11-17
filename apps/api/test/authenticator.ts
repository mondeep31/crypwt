import { toBase64Url } from '@crypwt/crypto';
import type {
  PasskeyAssertionJSON,
  PasskeyAssertionOptions,
  PasskeyRegistrationJSON,
  PasskeyRegistrationOptions,
} from '@crypwt/shared';
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto';

/**
 * A software passkey for tests. It produces real WebAuthn responses (P-256 signatures over
 * real authenticator data), so the server's checks run for real, and simulates PRF the
 * way authenticators implement it: an HMAC keyed by a secret held per credential.
 */

// --- minimal CBOR encoder: unsigned/negative ints, byte and text strings, maps ---------

function head(major: number, length: number): Buffer {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 0x100) return Buffer.from([(major << 5) | 24, length]);
  if (length < 0x10000) return Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
  throw new Error('too long for this encoder');
}

type Cbor = number | string | Uint8Array | Map<number | string, Cbor>;

function cbor(value: Cbor): Buffer {
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), value]);
  const parts = [head(5, value.size)];
  for (const [key, item] of value) parts.push(cbor(key), cbor(item));
  return Buffer.concat(parts);
}

const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest();
const b64 = (data: Uint8Array) => toBase64Url(new Uint8Array(data));

function u32(n: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n);
  return out;
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

export interface SoftPasskeyOptions {
  origin: string;
  /** Leave out user verification, as a bare tap would. */
  skipUserVerification?: boolean;
}

export class SoftPasskey {
  readonly credentialId = randomBytes(16);
  private readonly privateKey: KeyObject;
  private readonly publicJwk: { x: string; y: string };
  private readonly prfSecret = randomBytes(32);
  private counter = 0;
  private userHandle = '';

  constructor(private readonly options: SoftPasskeyOptions) {
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = pair.privateKey;
    this.publicJwk = pair.publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  }

  get id(): string {
    return b64(this.credentialId);
  }

  /** PRF as authenticators define it: HMAC over the input, salted by WebAuthn's label. */
  prf(input: Uint8Array): Uint8Array {
    const salt = sha256(Buffer.concat([Buffer.from('WebAuthn PRF\0'), input]));
    return new Uint8Array(createHmac('sha256', this.prfSecret).update(salt).digest());
  }

  private flags(extra = 0): number {
    return (
      (this.options.skipUserVerification ? FLAG_UP : FLAG_UP | FLAG_UV) | FLAG_BE | FLAG_BS | extra
    );
  }

  private clientData(type: string, challenge: string, origin = this.options.origin): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  create(options: PasskeyRegistrationOptions, origin?: string): PasskeyRegistrationJSON {
    this.userHandle = options.user.id;
    const coseKey = cbor(
      new Map<number, Cbor>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, Buffer.from(this.publicJwk.x, 'base64url')],
        [-3, Buffer.from(this.publicJwk.y, 'base64url')],
      ]),
    );
    const idLength = Buffer.alloc(2);
    idLength.writeUInt16BE(this.credentialId.length);
    const authData = Buffer.concat([
      sha256(Buffer.from(options.rpId)),
      Buffer.from([this.flags(FLAG_AT)]),
      u32(this.counter),
      Buffer.alloc(16), // AAGUID
      idLength,
      this.credentialId,
      coseKey,
    ]);
    const attestationObject = cbor(
      new Map<string, Cbor>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
      ]),
    );
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      response: {
        clientDataJSON: b64(this.clientData('webauthn.create', options.challenge, origin)),
        attestationObject: b64(attestationObject),
        transports: ['internal', 'hybrid'],
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }

  get(
    options: PasskeyAssertionOptions,
    overrides: { origin?: string; userHandle?: string } = {},
  ): PasskeyAssertionJSON {
    this.counter += 1;
    const authData = Buffer.concat([
      sha256(Buffer.from(options.rpId)),
      Buffer.from([this.flags()]),
      u32(this.counter),
    ]);
    const clientDataJSON = this.clientData('webauthn.get', options.challenge, overrides.origin);
    const signature = sign(
      'sha256',
      Buffer.concat([authData, sha256(clientDataJSON)]),
      this.privateKey,
    );
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      response: {
        clientDataJSON: b64(clientDataJSON),
        authenticatorData: b64(authData),
        signature: b64(signature),
        userHandle: overrides.userHandle ?? this.userHandle,
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
    };
  }
}
