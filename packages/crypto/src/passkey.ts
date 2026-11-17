import { decrypt, encrypt, KEY_LENGTH } from './aead';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8Encode, wipe } from './bytes';
import { deriveSubkey } from './kdf';

/**
 * Input to the WebAuthn PRF extension. It is the same for every passkey: the PRF output is
 * still unique per passkey (the authenticator mixes in a secret of that credential), and a
 * fixed input lets a discoverable login evaluate PRF before knowing which passkey is used.
 */
export const PASSKEY_PRF_SALT: Uint8Array = sha256(utf8Encode('crypwt/passkey-prf/v1'));

const context = (credentialId: string) => `crypwt/account-key/passkey/v1|${credentialId}`;

function passkeyKek(prfOutput: Uint8Array): Uint8Array {
  if (prfOutput.length < KEY_LENGTH) throw new Error('passkey PRF output is too short');
  return deriveSubkey(prfOutput, 'crypwt/passkey-kek/v1');
}

/**
 * Wraps the account key under a passkey's PRF output. The wrapped key is bound to the
 * credential id, so it cannot be swapped onto another passkey's record.
 */
export function wrapAccountKeyWithPasskey(
  accountKey: Uint8Array,
  prfOutput: Uint8Array,
  credentialId: string,
): string {
  const kek = passkeyKek(prfOutput);
  const wrapped = encrypt(kek, accountKey, context(credentialId));
  wipe(kek);
  return wrapped;
}

export function unwrapAccountKeyWithPasskey(
  prfOutput: Uint8Array,
  wrappedAccountKey: string,
  credentialId: string,
): Uint8Array {
  const kek = passkeyKek(prfOutput);
  try {
    return decrypt(kek, wrappedAccountKey, context(credentialId));
  } finally {
    wipe(kek);
  }
}
