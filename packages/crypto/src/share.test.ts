import { describe, expect, it } from 'vitest';
import { DecryptionError } from './aead';
import {
  decryptShare,
  decryptShareV2,
  deriveShareKeysV2,
  encryptShare,
  encryptShareV2,
  newShareKey,
  shareVerifierHash,
} from './share';

describe('share links', () => {
  it('opens only with the link key, and only under its own id', () => {
    const key = newShareKey();
    const content = { label: 'db', fields: { password: 'hunter2' } };
    const sealed = encryptShare(key, 'share-1', content);
    expect(decryptShare(key, 'share-1', sealed)).toEqual(content);
    expect(() => decryptShare(newShareKey(), 'share-1', sealed)).toThrow(DecryptionError);
    expect(() => decryptShare(key, 'share-2', sealed)).toThrow(DecryptionError);
  });

  it('rejects a truncated key', () => {
    expect(() => decryptShare(newShareKey().slice(0, 20), 'x', 'v1.AAAA')).toThrow(/damaged/);
  });

  it('v2 needs both the link key and the passcode', async () => {
    const key = newShareKey();
    const keys = await deriveShareKeysV2(key, 'open sesame');
    const sealed = encryptShareV2(keys, 's1', { a: 1 });
    expect(decryptShareV2(await deriveShareKeysV2(key, 'open sesame'), 's1', sealed)).toEqual({
      a: 1,
    });
    const wrong = await deriveShareKeysV2(key, 'open sesamE');
    expect(wrong.verifier).not.toBe(keys.verifier);
    expect(() => decryptShareV2(wrong, 's1', sealed)).toThrow(DecryptionError);
    expect(() => decryptShareV2(keys, 's2', sealed)).toThrow(DecryptionError);
    const other = await deriveShareKeysV2(newShareKey(), 'open sesame');
    expect(() => decryptShareV2(other, 's1', sealed)).toThrow(DecryptionError);
    expect(shareVerifierHash(keys.verifier)).not.toBe(keys.verifier);
  });
});
