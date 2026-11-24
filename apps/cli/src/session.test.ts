import { createAccount, DEFAULT_KDF_PARAMS, MIN_KDF_PARAMS, toBase64Url } from '@crypwt/crypto';
import type { Account, ApiClient } from '@crypwt/shared';
import { createECDH, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetEnclaveCache, setHelperRunner, type HelperRunner } from './keyseal';
import { setIo, terminalIo, type Io } from './prompt';
import { accountKeyFor, endShellSession, forgetUnlockedKey, keyState } from './session';
import { writeConfig, type CredentialName, type CredentialStore } from './store';

/** Counts Touch ID prompts; the "handle" is the private key itself. */
let prompts = 0;
let enclave = true;
const fakeEnclave: HelperRunner = async ([command, ...rest]) => {
  if (!enclave) return { code: 69, stdout: '', stderr: '' };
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
  prompts += 1;
  const key = createECDH('prime256v1');
  try {
    key.setPrivateKey(Buffer.from(rest[0]!, 'base64'));
    const secret = key.computeSecret(Buffer.from(rest[1]!, 'base64'));
    return { code: 0, stdout: secret.toString('base64'), stderr: '' };
  } catch {
    return { code: 65, stdout: '', stderr: 'bad handle' };
  }
};

function memoryStore(): CredentialStore & { data: Map<CredentialName, string> } {
  const data = new Map<CredentialName, string>();
  return {
    data,
    get: (name) => data.get(name) ?? null,
    set: (name, value) => void data.set(name, value),
    delete: (name) => void data.delete(name),
  };
}

const PASSWORD = 'correct horse battery staple';
let account: Account;
let accountKey: Uint8Array;
const api = {} as ApiClient;
let dir: string;
let previousRunner: HelperRunner;
const messages: string[] = [];

beforeAll(async () => {
  const created = await createAccount(PASSWORD, { ...DEFAULT_KDF_PARAMS, ...MIN_KDF_PARAMS });
  accountKey = created.accountKey;
  account = {
    id: 'a',
    email: 'a@example.com',
    isAdmin: false,
    publicKey: created.publicKey,
    wrappedPrivateKey: created.wrappedPrivateKey,
    wrappedAccountKey: created.wrappedAccountKey,
    kdfSalt: created.kdfSalt,
    kdfParams: created.kdfParams,
    totpEnabled: false,
    confirmAgentShares: true,
    createdAt: new Date().toISOString(),
  };
});

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'crypwt-session-'));
  process.env.CRYPWT_CONFIG_DIR = dir;
  process.env.CRYPWT_PASSWORD = PASSWORD;
  prompts = 0;
  enclave = true;
  messages.length = 0;
  resetEnclaveCache();
  previousRunner = setHelperRunner(fakeEnclave);
  const io: Io = { ...terminalIo, interactive: () => false, info: (t) => void messages.push(t) };
  setIo(io);
});

afterEach(() => {
  forgetUnlockedKey();
  endShellSession();
  setHelperRunner(previousRunner);
  resetEnclaveCache();
  setIo(terminalIo);
  delete process.env.CRYPWT_CONFIG_DIR;
  delete process.env.CRYPWT_PASSWORD;
  rmSync(dir, { recursive: true, force: true });
});

afterAll(() => resetEnclaveCache());

describe('getting the account key', () => {
  it('opens a sealed key with Touch ID, and only once per process', async () => {
    delete process.env.CRYPWT_PASSWORD;
    const store = memoryStore();
    const { sealAccountKey } = await import('./keyseal');
    store.set('sealed-account-key', await sealAccountKey(accountKey));

    expect(await accountKeyFor(store, account, api, 'show "x"')).toEqual(accountKey);
    expect(await accountKeyFor(store, account, api, 'show "y"')).toEqual(accountKey);
    expect(prompts).toBe(1);
    expect(keyState(store)).toBe('touch-id');
  });

  it('seals a plain key left by an older version and deletes it', async () => {
    const store = memoryStore();
    store.set('account-key', toBase64Url(accountKey));
    expect(await accountKeyFor(store, account, api, 'x')).toEqual(accountKey);
    expect(store.get('account-key')).toBeNull();
    expect(store.get('sealed-account-key')).not.toBeNull();
    expect(messages.join('\n')).toMatch(/behind Touch ID/);
  });

  it('deletes a plain key where there is no enclave', async () => {
    enclave = false;
    const store = memoryStore();
    store.set('account-key', toBase64Url(accountKey));
    await accountKeyFor(store, account, api, 'x');
    expect(store.data.size).toBe(0);
    expect(keyState(store)).toBe('locked');
  });

  it('keeps a plain key when the user opted in', async () => {
    writeConfig({ insecureKeyStore: true });
    const store = memoryStore();
    store.set('account-key', toBase64Url(accountKey));
    expect(await accountKeyFor(store, account, api, 'x')).toEqual(accountKey);
    expect(store.get('account-key')).not.toBeNull();
    expect(keyState(store)).toBe('insecure');
  });

  it('falls back to the password when the sealed key is unusable', async () => {
    const store = memoryStore();
    const { sealAccountKey } = await import('./keyseal');
    const sealed = JSON.parse(await sealAccountKey(accountKey));
    sealed.handle = Buffer.from(randomBytes(5)).toString('base64');
    store.set('sealed-account-key', JSON.stringify(sealed));
    expect(await accountKeyFor(store, account, api, 'x')).toEqual(accountKey);
    expect(messages.join('\n')).toMatch(/master password instead/);
  });

  it('remembers nothing after an unattended CRYPWT_PASSWORD unlock', async () => {
    const store = memoryStore();
    expect(await accountKeyFor(store, account, api, 'x')).toEqual(accountKey);
    expect(store.data.size).toBe(0);
  });
});
