import { decrypt, encrypt, KEY_LENGTH } from './aead';
import { argon2id } from 'hash-wasm';
import { sha256 } from '@noble/hashes/sha2.js';
import { fromBase64Url, randomBytes, toBase64Url, utf8Decode, utf8Encode } from './bytes';
import { deriveSubkey } from './kdf';

/**
 * One-time share links. A fresh random key encrypts the shared content; the key travels
 * only in the link's #fragment, which browsers never send to a server. The ciphertext is
 * bound to the share id, so it cannot be served under another link.
 */

const context = (shareId: string) => `crypwt/share/v1|${shareId}`;

/** A new link key, as it appears after the `#`. */
export function newShareKey(): string {
  return toBase64Url(randomBytes(KEY_LENGTH));
}

function keyBytes(shareKey: string): Uint8Array {
  let key: Uint8Array;
  try {
    key = fromBase64Url(shareKey);
  } catch {
    throw new Error('the link is incomplete or damaged');
  }
  if (key.length !== KEY_LENGTH) throw new Error('the link is incomplete or damaged');
  return key;
}

export function encryptShare(shareKey: string, shareId: string, content: unknown): string {
  return encrypt(keyBytes(shareKey), utf8Encode(JSON.stringify(content)), context(shareId));
}

export function decryptShare(shareKey: string, shareId: string, ciphertext: string): unknown {
  return JSON.parse(utf8Decode(decrypt(keyBytes(shareKey), ciphertext, context(shareId))));
}

// --- v2: passcode-protected links ---------------------------------------------------------
//
// The link key in the #fragment and a passcode set by the sender are both needed. The
// passcode is stretched with Argon2id salted by the link key, so the server, which never
// sees the fragment, cannot try passcodes offline. Two subkeys come out: one encrypts, and
// one is shown to the server to prove the passcode before it hands the ciphertext over. The
// server stores only a SHA-256 of that verifier, and limits wrong guesses.

const contextV2 = (shareId: string) => `crypwt/share/v2|${shareId}`;

/** Work factor for share passcodes: lighter than the master key, since it runs in browsers. */
export const SHARE_KDF = { memoryKiB: 32 * 1024, iterations: 3, parallelism: 1 } as const;
export const MIN_SHARE_PASSCODE = 6;

export interface ShareKeysV2 {
  encKey: Uint8Array;
  /** Sent to the server when opening; base64url. */
  verifier: string;
}

export async function deriveShareKeysV2(shareKey: string, passcode: string): Promise<ShareKeysV2> {
  const salt = keyBytes(shareKey);
  const stretched = await argon2id({
    password: passcode.normalize('NFKC'),
    salt,
    memorySize: SHARE_KDF.memoryKiB,
    iterations: SHARE_KDF.iterations,
    parallelism: SHARE_KDF.parallelism,
    hashLength: 32,
    outputType: 'binary',
  });
  return {
    encKey: deriveSubkey(stretched, 'crypwt/share/v2/enc'),
    verifier: toBase64Url(deriveSubkey(stretched, 'crypwt/share/v2/verify')),
  };
}

/** What the server stores to check a verifier: SHA-256, base64url. */
export function shareVerifierHash(verifier: string): string {
  return toBase64Url(sha256(fromBase64Url(verifier)));
}

export function encryptShareV2(keys: ShareKeysV2, shareId: string, content: unknown): string {
  return encrypt(keys.encKey, utf8Encode(JSON.stringify(content)), contextV2(shareId));
}

export function decryptShareV2(keys: ShareKeysV2, shareId: string, ciphertext: string): unknown {
  return JSON.parse(utf8Decode(decrypt(keys.encKey, ciphertext, contextV2(shareId))));
}
