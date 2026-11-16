import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concatBytes, fromBase64Url, randomBytes, toBase64Url, utf8Encode } from './bytes';

export const KEY_LENGTH = 32;
const NONCE_LENGTH = 24;
const TAG_LENGTH = 16;
const VERSION = 'v1';

export class DecryptionError extends Error {
  constructor(message = 'decryption failed') {
    super(message);
    this.name = 'DecryptionError';
  }
}

function assertKey(key: Uint8Array): void {
  if (key.length !== KEY_LENGTH) throw new Error('key must be 32 bytes');
}

/**
 * XChaCha20-Poly1305 with a random 192-bit nonce.
 * `context` is bound as associated data, so a ciphertext cannot be moved to another slot.
 * Output: `v1.<base64url(nonce || ciphertext || tag)>`.
 */
export function encrypt(key: Uint8Array, plaintext: Uint8Array, context: string): string {
  assertKey(key);
  const nonce = randomBytes(NONCE_LENGTH);
  const sealed = xchacha20poly1305(key, nonce, utf8Encode(context)).encrypt(plaintext);
  return `${VERSION}.${toBase64Url(concatBytes(nonce, sealed))}`;
}

export function decrypt(key: Uint8Array, envelope: string, context: string): Uint8Array {
  assertKey(key);
  const body = parseEnvelope(envelope);
  if (body.length < NONCE_LENGTH + TAG_LENGTH) throw new DecryptionError('malformed ciphertext');
  try {
    return xchacha20poly1305(key, body.subarray(0, NONCE_LENGTH), utf8Encode(context)).decrypt(
      body.subarray(NONCE_LENGTH),
    );
  } catch {
    throw new DecryptionError();
  }
}

export function parseEnvelope(envelope: string): Uint8Array {
  const dot = envelope.indexOf('.');
  if (dot < 0 || envelope.slice(0, dot) !== VERSION) {
    throw new DecryptionError('unsupported ciphertext version');
  }
  try {
    return fromBase64Url(envelope.slice(dot + 1));
  } catch {
    throw new DecryptionError('malformed ciphertext');
  }
}

export function formatEnvelope(body: Uint8Array): string {
  return `${VERSION}.${toBase64Url(body)}`;
}
