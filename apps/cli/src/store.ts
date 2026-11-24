import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export interface Config {
  apiUrl?: string;
  email?: string;
  org?: { id: string; name: string };
  project?: { id: string; name: string };
  /** The account key is kept in plain form, readable by any process running as you. */
  insecureKeyStore?: boolean;
}

export function configDir(): string {
  if (process.env.CRYPWT_CONFIG_DIR) return process.env.CRYPWT_CONFIG_DIR;
  const base = process.env.XDG_CONFIG_HOME || join(homedir(), '.config');
  return join(base, 'crypwt');
}

function ensureDir(): string {
  const dir = configDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function readConfig(): Config {
  const file = join(configDir(), 'config.json');
  if (!existsSync(file)) return {};
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as Config;
  } catch {
    return {};
  }
}

export function writeConfig(config: Config): void {
  writeFileSync(join(ensureDir(), 'config.json'), `${JSON.stringify(config, null, 2)}\n`, {
    mode: 0o600,
  });
}

export type CredentialName = 'token' | 'account-key' | 'sealed-account-key';

export interface CredentialStore {
  get(name: CredentialName): string | null;
  set(name: CredentialName, value: string): void;
  delete(name: CredentialName): void;
}

/** macOS Keychain, Windows Credential Manager or the Secret Service on Linux. */
async function keyringStore(scope: string): Promise<CredentialStore> {
  const { Entry } = await import('@napi-rs/keyring');
  const entry = (name: CredentialName) => new Entry('crypwt', `${scope}#${name}`);
  // Fails here, not later, when no keyring service is available.
  entry('token').getPassword();
  return {
    get: (name) => entry(name).getPassword(),
    set: (name, value) => entry(name).setPassword(value),
    delete: (name) => {
      try {
        entry(name).deletePassword();
      } catch {
        // Nothing stored.
      }
    },
  };
}

/**
 * For machines without a keyring (containers, CI, headless servers).
 * The file is readable only by the owner, but it is not encrypted at rest.
 */
function fileStore(scope: string): CredentialStore {
  const file = join(ensureDir(), 'credentials.json');
  const read = (): Record<string, string> => {
    try {
      return JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
    } catch {
      return {};
    }
  };
  const write = (data: Record<string, string>) => {
    if (Object.keys(data).length === 0) {
      rmSync(file, { force: true });
      return;
    }
    writeFileSync(file, JSON.stringify(data), { mode: 0o600 });
    chmodSync(file, 0o600);
  };
  return {
    get: (name) => read()[`${scope}#${name}`] ?? null,
    set: (name, value) => write({ ...read(), [`${scope}#${name}`]: value }),
    delete: (name) => {
      const data = read();
      delete data[`${scope}#${name}`];
      write(data);
    },
  };
}

let warned = false;

export async function credentials(apiUrl: string): Promise<CredentialStore> {
  if (process.env.CRYPWT_CREDENTIAL_STORE !== 'file') {
    try {
      return await keyringStore(apiUrl);
    } catch {
      if (!warned) {
        warned = true;
        process.stderr.write(
          'warning: no system keyring available, storing the session in an owner-only file\n',
        );
      }
    }
  }
  return fileStore(apiUrl);
}
