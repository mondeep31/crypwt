import { decrypt, encrypt, KEY_LENGTH } from './aead';
import { fromBase64Url, randomBytes, toBase64Url, utf8Decode, utf8Encode } from './bytes';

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
