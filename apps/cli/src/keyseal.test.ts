import { createECDH, randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  enclaveAvailable,
  openSealedKey,
  resetEnclaveCache,
  sealAccountKey,
  setHelperRunner,
  type HelperRunner,
} from './keyseal';

/** A stand-in for crypwt-enclave: the "handle" is just the private key. */
function fakeEnclave(opts: { approve?: () => boolean; reasons?: string[] } = {}): HelperRunner {
  return async (args) => {
    const [command, ...rest] = args;
    if (command === 'available') return { code: 0, stdout: '', stderr: '' };
    if (command === 'create') {
      const key = createECDH('prime256v1');
      key.generateKeys();
      const out = {
        handle: key.getPrivateKey().toString('base64'),
        publicKey: key.getPublicKey().toString('base64'),
      };
      return { code: 0, stdout: JSON.stringify(out), stderr: '' };
    }
    if (command === 'derive') {
      opts.reasons?.push(rest[rest.indexOf('--reason') + 1]!);
      if (opts.approve && !opts.approve()) return { code: 75, stdout: '', stderr: 'cancelled' };
      const key = createECDH('prime256v1');
      try {
        key.setPrivateKey(Buffer.from(rest[0]!, 'base64'));
      } catch {
        return { code: 65, stdout: '', stderr: 'bad handle' };
      }
      const secret = key.computeSecret(Buffer.from(rest[1]!, 'base64'));
      return { code: 0, stdout: secret.toString('base64'), stderr: '' };
    }
    return { code: 64, stdout: '', stderr: 'usage' };
  };
}

let previous: HelperRunner;
beforeEach(() => resetEnclaveCache());
afterEach(() => {
  if (previous) setHelperRunner(previous);
  resetEnclaveCache();
});

describe('sealed account key', () => {
  it('opens what it sealed, with the reason on the prompt', async () => {
    const reasons: string[] = [];
    previous = setHelperRunner(fakeEnclave({ reasons }));
    const accountKey = new Uint8Array(randomBytes(32));
    const stored = await sealAccountKey(accountKey);
    expect(stored).not.toContain(Buffer.from(accountKey).toString('base64'));
    expect(await openSealedKey(stored, 'show "db"')).toEqual(accountKey);
    expect(reasons).toEqual(['crypwt: show "db"']);
  });

  it('refuses when Touch ID is cancelled', async () => {
    previous = setHelperRunner(fakeEnclave({ approve: () => false }));
    const stored = await sealAccountKey(new Uint8Array(32));
    await expect(openSealedKey(stored, 'x')).rejects.toThrow(/cancelled/);
  });

  it('does not open a box sealed to another enclave key', async () => {
    previous = setHelperRunner(fakeEnclave());
    const first = JSON.parse(await sealAccountKey(new Uint8Array(32))) as { handle: string };
    const second = JSON.parse(await sealAccountKey(new Uint8Array(32)));
    second.handle = first.handle;
    await expect(openSealedKey(JSON.stringify(second), 'x')).rejects.toThrow();
  });

  it('reports a damaged store', async () => {
    previous = setHelperRunner(fakeEnclave());
    await expect(openSealedKey('not json', 'x')).rejects.toThrow(/another Mac or is damaged/);
  });

  it('treats a missing helper as no enclave', async () => {
    previous = setHelperRunner(async () => ({ code: 69, stdout: '', stderr: '' }));
    expect(await enclaveAvailable()).toBe(false);
  });
});
