import { describe, expect, it } from 'vitest';
import { utf8Decode, utf8Encode } from './bytes';
import { decryptExport, encryptExport, ExportPasswordError } from './export';
import type { KdfParams } from './kdf';

const FAST: KdfParams = {
  algorithm: 'argon2id',
  memoryKiB: 19 * 1024,
  iterations: 2,
  parallelism: 1,
};

describe('encrypted exports', () => {
  it('round-trips with the right password and a fresh salt each time', async () => {
    const data = utf8Encode(JSON.stringify({ hello: 'world' }));
    const a = await encryptExport('a long export passphrase', data, FAST);
    const b = await encryptExport('a long export passphrase', data, FAST);
    expect(a).toMatchObject({ format: 'crypwt-export-encrypted', version: 1, kdf: FAST });
    expect(a.kdf.salt).not.toBe(b.kdf.salt);
    expect(a.ciphertext).not.toContain('hello');
    // Survives a trip through JSON text, as it does through a file.
    const opened = await decryptExport('a long export passphrase', JSON.parse(JSON.stringify(a)));
    expect(utf8Decode(opened)).toBe('{"hello":"world"}');
  });

  it('defaults to the account key derivation parameters', async () => {
    const sealed = await encryptExport('pw', utf8Encode('x'));
    expect(sealed.kdf).toMatchObject({ algorithm: 'argon2id', memoryKiB: 64 * 1024 });
  });

  it('rejects a wrong password and a tampered file with a clear error', async () => {
    const sealed = await encryptExport('right password', utf8Encode('x'), FAST);
    await expect(decryptExport('wrong password', sealed)).rejects.toThrow(ExportPasswordError);
    await expect(decryptExport('wrong password', sealed)).rejects.toThrow(/wrong export password/);
    const tampered = { ...sealed, ciphertext: `${sealed.ciphertext.slice(0, -4)}AAAA` };
    await expect(decryptExport('right password', tampered)).rejects.toThrow(ExportPasswordError);
  });

  it('refuses weak or absurd key derivation parameters from the file', async () => {
    const sealed = await encryptExport('pw', utf8Encode('x'), FAST);
    await expect(
      decryptExport('pw', { ...sealed, kdf: { ...sealed.kdf, memoryKiB: 8 } }),
    ).rejects.toThrow(/key derivation/);
    await expect(decryptExport('pw', { format: 'other' })).rejects.toThrow(/not an encrypted/);
  });
});
