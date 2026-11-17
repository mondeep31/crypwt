import { describe, expect, it } from 'vitest';
import { DecryptionError } from './aead';
import { randomBytes } from './bytes';
import {
  PASSKEY_PRF_SALT,
  unwrapAccountKeyWithPasskey,
  wrapAccountKeyWithPasskey,
} from './passkey';

describe('passkey unlock', () => {
  it('wraps the account key under a PRF output and the credential id', () => {
    const accountKey = randomBytes(32);
    const prf = randomBytes(32);
    const wrapped = wrapAccountKeyWithPasskey(accountKey, prf, 'cred-a');
    expect(unwrapAccountKeyWithPasskey(prf, wrapped, 'cred-a')).toEqual(accountKey);

    // Another passkey's output, or this wrapped key moved to another credential, opens nothing.
    expect(() => unwrapAccountKeyWithPasskey(randomBytes(32), wrapped, 'cred-a')).toThrow(
      DecryptionError,
    );
    expect(() => unwrapAccountKeyWithPasskey(prf, wrapped, 'cred-b')).toThrow(DecryptionError);
  });

  it('uses a fixed 32-byte PRF input and refuses short outputs', () => {
    expect(PASSKEY_PRF_SALT).toHaveLength(32);
    expect(() => wrapAccountKeyWithPasskey(randomBytes(32), randomBytes(16), 'c')).toThrow();
  });
});
