import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { DecryptionError, formatEnvelope, parseEnvelope } from './aead';
import { concatBytes, randomBytes, utf8Encode, wipe } from './bytes';
import { deriveSubkey } from './kdf';

const PUBLIC_KEY_LENGTH = 32;
const NONCE_LENGTH = 24;
const TAG_LENGTH = 16;

export interface KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export function generateKeyPair(): KeyPair {
  const privateKey = x25519.utils.randomSecretKey();
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

export function publicKeyFromPrivate(privateKey: Uint8Array): Uint8Array {
  return x25519.getPublicKey(privateKey);
}

function sealKey(shared: Uint8Array, ephemeralPublic: Uint8Array, recipientPublic: Uint8Array) {
  return deriveSubkey(shared, 'crypwt/seal/v1', concatBytes(ephemeralPublic, recipientPublic));
}

/**
 * Anonymous public-key encryption: ephemeral X25519, HKDF-SHA256, XChaCha20-Poly1305.
 * Output: `v1.<base64url(ephemeralPublic || nonce || ciphertext || tag)>`.
 */
export function seal(recipientPublic: Uint8Array, plaintext: Uint8Array, context: string): string {
  if (recipientPublic.length !== PUBLIC_KEY_LENGTH) throw new Error('invalid public key');
  const ephemeral = generateKeyPair();
  const shared = x25519.getSharedSecret(ephemeral.privateKey, recipientPublic);
  const key = sealKey(shared, ephemeral.publicKey, recipientPublic);
  const nonce = randomBytes(NONCE_LENGTH);
  const sealed = xchacha20poly1305(key, nonce, utf8Encode(context)).encrypt(plaintext);
  wipe(shared, key, ephemeral.privateKey);
  return formatEnvelope(concatBytes(ephemeral.publicKey, nonce, sealed));
}

export function unseal(
  recipientPrivate: Uint8Array,
  envelope: string,
  context: string,
): Uint8Array {
  const body = parseEnvelope(envelope);
  if (body.length < PUBLIC_KEY_LENGTH + NONCE_LENGTH + TAG_LENGTH) {
    throw new DecryptionError('malformed ciphertext');
  }
  const ephemeralPublic = body.subarray(0, PUBLIC_KEY_LENGTH);
  const nonce = body.subarray(PUBLIC_KEY_LENGTH, PUBLIC_KEY_LENGTH + NONCE_LENGTH);
  try {
    const shared = x25519.getSharedSecret(recipientPrivate, ephemeralPublic);
    const key = sealKey(shared, ephemeralPublic, x25519.getPublicKey(recipientPrivate));
    const plaintext = xchacha20poly1305(key, nonce, utf8Encode(context)).decrypt(
      body.subarray(PUBLIC_KEY_LENGTH + NONCE_LENGTH),
    );
    wipe(shared, key);
    return plaintext;
  } catch {
    throw new DecryptionError();
  }
}

/** Short identifier for out-of-band verification of a public key. */
export function fingerprint(publicKey: Uint8Array): string {
  const digest = sha256(publicKey).subarray(0, 16);
  const hex = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.match(/.{4}/g)!.join(' ');
}
