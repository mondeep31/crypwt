import { fromBase64Url, toBase64Url, wipe } from '@crypwt/crypto';
import {
  ApiError,
  createApiClient,
  Vault,
  type Account,
  type ApiClient,
  type Org,
  type Project,
  type SecretMeta,
} from '@crypwt/shared';
import { VERSION } from './version';
import { enclaveAvailable, openSealedKey, sealAccountKey, UnusableSealedKeyError } from './keyseal';
import { CliError, confirm, info, interactive, masterPassword } from './prompt';
import { credentials, readConfig, writeConfig, type CredentialStore } from './store';

/** Set when a server builds the CLI it hands out, so `crypwt login` needs no --url there. */
declare const __CRYPWT_DEFAULT_API_URL__: string | undefined;

export const DEFAULT_API_URL =
  (typeof __CRYPWT_DEFAULT_API_URL__ !== 'undefined' && __CRYPWT_DEFAULT_API_URL__) ||
  'http://localhost:3000/api';

export function apiUrl(override?: string): string {
  const url = override ?? process.env.CRYPWT_API_URL ?? readConfig().apiUrl ?? DEFAULT_API_URL;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new CliError(`invalid server URL: ${url}`);
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !local) {
    throw new CliError('refusing to talk to a remote server without https');
  }
  return url.replace(/\/+$/, '');
}

export function client(url: string, token?: string): ApiClient {
  return createApiClient({ baseUrl: url, token: () => token, userAgent: `crypwt-cli/${VERSION}` });
}

/**
 * The account key while this process runs: one command, or a whole interactive shell.
 * It never reaches disk in plain form unless the user opted in with --remember-insecurely.
 */
let unlockedKey: Uint8Array | null = null;

/** Drops the key held in memory (lock, logout, leaving the shell). */
export function forgetUnlockedKey(): void {
  if (unlockedKey) wipe(unlockedKey);
  unlockedKey = null;
}

/** Whether this process holds the key, so nothing will ask for it. */
export function isKeyHeld(): boolean {
  return unlockedKey !== null;
}

let shellSession = false;

/** The interactive shell keeps the key for its whole session; one Touch ID covers it. */
export function startShellSession(): void {
  shellSession = true;
}

export function endShellSession(): void {
  shellSession = false;
  forgetUnlockedKey();
}

/**
 * Keeps the account key for later commands: sealed behind Touch ID where the Mac has a
 * Secure Enclave, in plain form only if the user asked for that, otherwise not at all.
 */
async function rememberAccountKey(store: CredentialStore, accountKey: Uint8Array): Promise<void> {
  unlockedKey = new Uint8Array(accountKey);
  if (readConfig().insecureKeyStore) {
    store.set('account-key', toBase64Url(accountKey));
    store.delete('sealed-account-key');
    return;
  }
  store.delete('account-key');
  if (await enclaveAvailable()) store.set('sealed-account-key', await sealAccountKey(accountKey));
}

export async function saveSession(url: string, email: string, token: string, vault: Vault) {
  const store = await credentials(url);
  store.set('token', token);
  const previous = readConfig();
  // The selected project belongs to the previous account or server.
  const sameAccount = previous.apiUrl === url && previous.email === email;
  writeConfig({
    apiUrl: url,
    email,
    project: sameAccount ? previous.project : undefined,
    insecureKeyStore: sameAccount ? previous.insecureKeyStore : undefined,
  });
  await rememberAccountKey(store, vault.exportAccountKey());
}

/** Stores the key in plain form (today's behaviour before Touch ID), or stops doing so. */
export async function setInsecureKeyStore(url: string, enabled: boolean, vault: Vault) {
  writeConfig({ ...readConfig(), insecureKeyStore: enabled || undefined });
  await rememberAccountKey(await credentials(url), vault.exportAccountKey());
}

export async function clearSession(url: string, keepToken = false) {
  const store = await credentials(url);
  store.delete('account-key');
  store.delete('sealed-account-key');
  forgetUnlockedKey();
  if (!keepToken) store.delete('token');
}

export type KeyState = 'touch-id' | 'insecure' | 'shell' | 'locked';

/** How a command would get the key right now. No prompt, no network. */
export function keyState(store: CredentialStore): KeyState {
  if (store.get('sealed-account-key')) return 'touch-id';
  if (store.get('account-key') && readConfig().insecureKeyStore) return 'insecure';
  if (shellSession && unlockedKey) return 'shell';
  return 'locked';
}

async function runMaintenance(vault: Vault): Promise<void> {
  try {
    const result = await vault.maintain((request) =>
      confirm(
        `An agent shared "${request.projectName}" with ${request.email} as ${request.role}` +
          `${request.confirmRequired ? ' (your organization asks you to approve this)' : ''}. Hand over the key?`,
      ),
    );
    for (const project of result.rotated) {
      info(`rotated the key of "${project.name}" after a member was removed`);
    }
    for (const request of result.fulfilled) {
      info(`gave ${request.email} the key to "${request.projectName}"`);
    }
    for (const failure of result.failed) {
      info(
        `warning: could not ${failure.action === 'rotate' ? 'rotate the key of' : 'hand over the key to'} "${failure.projectName}" (${failure.error}); will retry`,
      );
    }
    if (result.awaitingConfirmation.length > 0 && !interactive()) {
      info(
        `${result.awaitingConfirmation.length} agent share(s) await confirmation, run: crypwt sync`,
      );
    }
  } catch (error) {
    // Housekeeping must never block the command the user actually asked for.
    info(
      `warning: background sync failed (${error instanceof Error ? error.message : 'unknown error'})`,
    );
  }
}

/** Gives the personal vault its first project; the server cannot make the key itself. */
async function ensurePersonalVault(vault: Vault): Promise<void> {
  try {
    const created = await vault.ensurePersonalProject();
    if (created) info(`created your personal vault "${created.orgName} / ${created.name}"`);
  } catch {
    // Not worth failing the command over; it is tried again next time.
  }
}

/**
 * Gets the account key, asking as little as possible: the key already held by this process,
 * then Touch ID for the sealed key, then the master password.
 */
export async function accountKeyFor(
  store: CredentialStore,
  account: Account,
  api: ApiClient,
  reason: string,
): Promise<Uint8Array> {
  if (unlockedKey) return unlockedKey;

  const plain = store.get('account-key');
  if (plain) {
    const key = fromBase64Url(plain);
    if (readConfig().insecureKeyStore) {
      unlockedKey = key;
      return key;
    }
    // A plain key from before Touch ID unlock: seal it, or drop it where that is impossible.
    await rememberAccountKey(store, key);
    info(
      store.get('sealed-account-key')
        ? 'Moved the stored key behind Touch ID; reading a secret now asks for your fingerprint.'
        : 'Removed the stored key; commands that read secrets now ask for the master password.',
    );
    if (unlockedKey) return unlockedKey;
  }

  const sealed = store.get('sealed-account-key');
  if (sealed && (await enclaveAvailable())) {
    try {
      unlockedKey = await openSealedKey(sealed, reason);
      return unlockedKey;
    } catch (error) {
      if (!(error instanceof UnusableSealedKeyError)) throw error;
      // Copied from another Mac, or the enclave key is gone: start again from the password.
      store.delete('sealed-account-key');
      info(`${error.message}; asking for the master password instead.`);
    }
  }

  const vault = await Vault.unlock(api, account, await masterPassword());
  const key = vault.exportAccountKey();
  if (process.env.CRYPWT_PASSWORD) {
    // Unattended use: nothing is remembered beyond this process.
    unlockedKey = key;
  } else {
    await rememberAccountKey(store, key);
  }
  return unlockedKey ?? key;
}

async function open(
  reason: string | null,
): Promise<{ api: ApiClient; url: string; vault?: Vault }> {
  const url = apiUrl();
  const store = await credentials(url);
  const token = store.get('token');
  if (!token) throw new CliError('not logged in, run: crypwt login');
  const api = client(url, token);
  // Commands that touch no value never prompt; background duties wait for one that does.
  if (reason === null && !unlockedKey) return { api, url };

  const account = await api.account.get();
  const key = await accountKeyFor(store, account, api, reason ?? 'unlock your vault');
  const vault = Vault.fromAccountKey(api, account, key);
  await runMaintenance(vault);
  await ensurePersonalVault(vault);
  return { api, url, vault };
}

/**
 * An authenticated client for commands that touch no secret value. It never asks for
 * Touch ID or the password; when the key is already held it still does the background duties.
 */
export async function openApi(): Promise<{ api: ApiClient; url: string }> {
  return open(null);
}

/**
 * An unlocked vault. `reason` is shown on the Touch ID sheet, e.g. `show "prod-db"`.
 * Opening one performs the client's background duties: handing keys to newly shared
 * members and rotating keys after a removal.
 */
export async function openVault(reason = 'unlock your vault'): Promise<Vault> {
  return (await open(reason)).vault!;
}

export async function findOrg(api: ApiClient, reference?: string): Promise<Org> {
  const wanted = reference ?? process.env.CRYPWT_ORG;
  const { orgs } = await api.orgs.list();
  if (!wanted) {
    const selected = readConfig().org;
    if (selected) {
      const org = orgs.find((o) => o.id === selected.id);
      if (!org) throw new CliError(`organization "${selected.name}" is no longer available`);
      return org;
    }
    if (orgs.length === 1) return orgs[0]!;
    // Everyone has a personal vault; with one other org, that one is meant.
    const shared = orgs.filter((o) => !o.personal);
    if (shared.length === 1) return shared[0]!;
    throw new CliError(
      orgs.length === 0
        ? 'you are not in any organization yet, run: crypwt org create <name>'
        : 'no organization selected, run: crypwt org use <name>',
    );
  }
  const needle = wanted.toLowerCase();
  const matches = orgs.filter((o) => o.id === needle || o.name.toLowerCase() === needle);
  if (matches.length === 0) throw new CliError(`no organization "${wanted}"`);
  if (matches.length > 1) {
    throw new CliError(`several organizations are named "${wanted}", use the id`);
  }
  return matches[0]!;
}

export async function findProject(api: ApiClient, reference?: string): Promise<Project> {
  const wanted = reference ?? process.env.CRYPWT_PROJECT;
  const { projects } = await api.projects.list();
  if (!wanted) {
    const selected = readConfig().project;
    if (!selected) throw new CliError('no project selected, run: crypwt project use <name>');
    const project = projects.find((p) => p.id === selected.id);
    if (!project) throw new CliError(`project "${selected.name}" is no longer available`);
    return project;
  }
  const needle = wanted.toLowerCase();
  let matches = projects.filter((p) => p.id === needle || p.name.toLowerCase() === needle);
  // The same name may exist in several orgs; the selected org breaks the tie.
  const currentOrg = readConfig().org?.id;
  if (matches.length > 1 && currentOrg) {
    const inOrg = matches.filter((p) => p.orgId === currentOrg);
    if (inOrg.length > 0) matches = inOrg;
  }
  if (matches.length === 0) throw new CliError(`no project "${wanted}"`);
  if (matches.length > 1) throw new CliError(`several projects are named "${wanted}", use the id`);
  return matches[0]!;
}

export async function findSecret(
  api: ApiClient,
  project: Project,
  label: string,
): Promise<SecretMeta> {
  const { secrets } = await api.secrets.list(project.id);
  const secret = secrets.find((s) => s.label === label) ?? secrets.find((s) => s.id === label);
  if (!secret) throw new CliError(`no secret "${label}" in "${project.name}"`);
  return secret;
}

export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === 'session_expired' || error.status === 401) {
      return `${error.message} (run: crypwt login)`;
    }
    return error.message;
  }
  if (error instanceof Error) {
    return error.name === 'DecryptionError'
      ? 'could not decrypt, wrong password or key'
      : error.message;
  }
  return 'unexpected error';
}
