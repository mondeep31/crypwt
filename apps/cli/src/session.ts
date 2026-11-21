import { fromBase64Url, toBase64Url } from '@crypwt/crypto';
import {
  ApiError,
  createApiClient,
  Vault,
  type ApiClient,
  type Org,
  type Project,
  type SecretMeta,
} from '@crypwt/shared';
import { CliError, confirm, info, interactive, masterPassword } from './prompt';
import { credentials, readConfig, writeConfig } from './store';

export const DEFAULT_API_URL = 'http://localhost:3000/api';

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
  return createApiClient({ baseUrl: url, token: () => token, userAgent: 'crypwt-cli/0.1.0' });
}

export async function saveSession(url: string, email: string, token: string, vault: Vault) {
  const store = await credentials(url);
  store.set('token', token);
  store.set('account-key', toBase64Url(vault.exportAccountKey()));
  const previous = readConfig();
  // The selected project belongs to the previous account or server.
  const sameAccount = previous.apiUrl === url && previous.email === email;
  writeConfig({ apiUrl: url, email, project: sameAccount ? previous.project : undefined });
}

export async function clearSession(url: string, keepToken = false) {
  const store = await credentials(url);
  store.delete('account-key');
  if (!keepToken) store.delete('token');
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

async function open(needKey: boolean): Promise<{ api: ApiClient; url: string; vault?: Vault }> {
  const url = apiUrl();
  const store = await credentials(url);
  const token = store.get('token');
  if (!token) throw new CliError('not logged in, run: crypwt login');
  const api = client(url, token);

  const stored = store.get('account-key');
  if (!stored && !needKey) return { api, url };

  const account = await api.account.get();
  let vault: Vault;
  if (stored) {
    vault = Vault.fromAccountKey(api, account, fromBase64Url(stored));
  } else {
    vault = await Vault.unlock(api, account, await masterPassword());
    store.set('account-key', toBase64Url(vault.exportAccountKey()));
  }
  await runMaintenance(vault);
  await ensurePersonalVault(vault);
  return { api, url, vault };
}

/**
 * An authenticated client for commands that touch no secret value.
 * While the vault is unlocked it still performs the background duties below.
 */
export async function openApi(): Promise<{ api: ApiClient; url: string }> {
  return open(false);
}

/**
 * An unlocked vault. Opening one performs the client's background duties:
 * handing keys to newly shared members and rotating keys after a removal.
 */
export async function openVault(): Promise<Vault> {
  return (await open(true)).vault!;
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
