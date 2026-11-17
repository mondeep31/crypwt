import { describe, expect, it } from 'vitest';
import { DecryptionError } from './aead';
import { decryptShare, encryptShare, newShareKey } from './share';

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
});
