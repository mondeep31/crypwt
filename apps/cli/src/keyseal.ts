import { decrypt, deriveSubkey, encrypt, fromBase64Url, toBase64Url, wipe } from '@crypwt/crypto';
import { execFile, execFileSync } from 'node:child_process';
import { createECDH } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CliError } from './prompt';

/**
 * The account key, sealed to a Secure Enclave key that only Touch ID (or the Mac password)
 * can use. What is stored is useless on its own: reading the keychain gets an agent nothing.
 *
 * Sealing needs no prompt: an ephemeral P-256 key agrees a secret with the enclave's public
 * key. Opening asks the enclave to redo that agreement, which is where Touch ID comes in.
 */
interface SealedKey {
  v: 1;
  /** Opaque Secure Enclave handle; works on this Mac only, and only after Touch ID. */
  handle: string;
  ephemeralPublicKey: string;
  box: string;
}

const HKDF_INFO = 'crypwt cli enclave seal v1';
const BOX_CONTEXT = 'crypwt:cli:sealed-account-key';

export interface HelperResult {
  code: number;
  stdout: string;
  stderr: string;
}
export type HelperRunner = (args: string[]) => Promise<HelperResult>;

/** The stored key cannot be opened on this Mac at all; the password has to be used. */
export class UnusableSealedKeyError extends CliError {
  constructor() {
    super('the stored key belongs to another Mac or is damaged');
    this.name = 'UnusableSealedKeyError';
  }
}

/** Exit codes of crypwt-enclave. */
const CODE = { badInput: 65, unavailable: 69, cancelled: 75 } as const;

function helperPath(): string | null {
  const override = process.env.CRYPWT_ENCLAVE_HELPER;
  if (override) return override;
  // Next to the bundle in dist/, or the built copy when running from source.
  for (const relative of ['./native/crypwt-enclave', '../dist/native/crypwt-enclave']) {
    const path = fileURLToPath(new URL(relative, import.meta.url));
    if (existsSync(path)) return path;
  }
  return buildHelper();
}

/**
 * Installs that skipped the postinstall step (npm may refuse install scripts) build the
 * helper here, once, if the Xcode command line tools are present.
 */
function buildHelper(): string | null {
  if (process.platform !== 'darwin') return null;
  const source = fileURLToPath(new URL('../native/macos/crypwt-enclave.swift', import.meta.url));
  if (!existsSync(source) || !import.meta.url.includes('/dist/')) return null;
  const target = fileURLToPath(new URL('./native/crypwt-enclave', import.meta.url));
  try {
    mkdirSync(dirname(target), { recursive: true });
    process.stderr.write('Building the Touch ID helper (once)...\n');
    execFileSync('swiftc', ['-O', source, '-o', target], { stdio: 'ignore', timeout: 180_000 });
    return target;
  } catch {
    return null;
  }
}

const execHelper: HelperRunner = (args) =>
  new Promise((resolve) => {
    const path = helperPath();
    if (process.platform !== 'darwin' || !path) {
      resolve({ code: CODE.unavailable, stdout: '', stderr: 'no Secure Enclave helper' });
      return;
    }
    execFile(path, args, { encoding: 'utf8', timeout: 120_000 }, (error, stdout, stderr) => {
      const code = error ? (typeof error.code === 'number' ? error.code : 1) : 0;
      resolve({ code, stdout, stderr });
    });
  });

let runner: HelperRunner = execHelper;

/** For tests: replaces the helper and returns the previous runner. */
export function setHelperRunner(next: HelperRunner): HelperRunner {
  const previous = runner;
  runner = next;
  return previous;
}

let availability: Promise<boolean> | undefined;

export function enclaveAvailable(): Promise<boolean> {
  if (process.env.CRYPWT_NO_ENCLAVE) return Promise.resolve(false);
  availability ??= runner(['available']).then((r) => r.code === 0);
  return availability;
}

/** For tests: forget the cached availability. */
export function resetEnclaveCache(): void {
  availability = undefined;
}

function wrappingKey(shared: Uint8Array, ephemeralPublic: Uint8Array): Uint8Array {
  return deriveSubkey(shared, HKDF_INFO, ephemeralPublic);
}

function helperFailure(result: HelperResult, action: string): CliError {
  if (result.code === CODE.cancelled)
    return new CliError('Touch ID was cancelled; nothing was decrypted');
  if (result.code === CODE.badInput) return new UnusableSealedKeyError();
  const detail = result.stderr.trim().replace(/^crypwt-enclave: /, '');
  return new CliError(`could not ${action} with the Secure Enclave${detail ? ` (${detail})` : ''}`);
}

/** Seals the account key to a new enclave key. No prompt. Returns what to store. */
export async function sealAccountKey(accountKey: Uint8Array): Promise<string> {
  const created = await runner(['create']);
  if (created.code !== 0) throw helperFailure(created, 'create a key');
  const { handle, publicKey } = JSON.parse(created.stdout) as { handle: string; publicKey: string };

  const ephemeral = createECDH('prime256v1');
  const ephemeralPublic = new Uint8Array(ephemeral.generateKeys());
  const shared = new Uint8Array(ephemeral.computeSecret(Buffer.from(publicKey, 'base64')));
  const key = wrappingKey(shared, ephemeralPublic);
  const sealed: SealedKey = {
    v: 1,
    handle,
    ephemeralPublicKey: toBase64Url(ephemeralPublic),
    box: encrypt(key, accountKey, BOX_CONTEXT),
  };
  wipe(shared, key);
  return JSON.stringify(sealed);
}

/** Opens a sealed account key. Shows the Touch ID sheet with `reason`. */
export async function openSealedKey(stored: string, reason: string): Promise<Uint8Array> {
  let sealed: SealedKey;
  try {
    sealed = JSON.parse(stored) as SealedKey;
    if (sealed.v !== 1) throw new Error('version');
  } catch {
    throw new UnusableSealedKeyError();
  }
  const ephemeralPublic = fromBase64Url(sealed.ephemeralPublicKey);
  const result = await runner([
    'derive',
    sealed.handle,
    Buffer.from(ephemeralPublic).toString('base64'),
    '--reason',
    `crypwt: ${reason}`,
  ]);
  if (result.code !== 0) throw helperFailure(result, 'open the key');
  const shared = new Uint8Array(Buffer.from(result.stdout.trim(), 'base64'));
  const key = wrappingKey(shared, ephemeralPublic);
  try {
    return decrypt(key, sealed.box, BOX_CONTEXT);
  } catch {
    throw new UnusableSealedKeyError();
  } finally {
    wipe(shared, key);
  }
}
