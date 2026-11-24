import { apiUrl, findOrg, findProject, isKeyHeld, keyState, openApi } from '../session';
import { credentials, readConfig } from '../store';
import type { Value, ValueKind } from './complete';

/** Fetches what the completion menu offers for an argument. Labels and names only. */
export async function loadValues(kind: ValueKind, project?: string): Promise<Value[]> {
  const { api } = await openApi();
  switch (kind) {
    case 'secret': {
      const found = await findProject(api, project);
      const { secrets } = await api.secrets.list(found.id);
      return secrets.map((s) => ({ value: s.label, detail: s.type }));
    }
    case 'project': {
      const { projects } = await api.projects.list();
      return projects.map((p) => ({ value: p.name, detail: p.orgName }));
    }
    case 'org': {
      const { orgs } = await api.orgs.list();
      return orgs.map((o) => ({ value: o.name, detail: o.personal ? 'personal vault' : o.role }));
    }
    case 'webhook': {
      const org = await findOrg(api);
      const { webhooks } = await api.orgs.webhooks(org.id);
      return webhooks.map((w) => ({
        value: w.id.slice(0, 8),
        detail: `${w.url}${w.enabled ? '' : ' (disabled)'}`,
      }));
    }
  }
}

export interface Status {
  server: string;
  email: string | null;
  org: string | null;
  project: string | null;
  loggedIn: boolean;
  /** The key is held by this shell, or stored in plain form: nothing will ask. */
  unlocked: boolean;
  /** The key is sealed; the first command that needs it asks for Touch ID. */
  sealed?: boolean;
}

/** Read from local config and the credential store; no network. */
export async function readStatus(): Promise<Status> {
  const config = readConfig();
  let server = config.apiUrl ?? '';
  let loggedIn = false;
  let unlocked = false;
  let sealed = false;
  try {
    const url = apiUrl();
    server = url;
    const store = await credentials(url);
    loggedIn = Boolean(store.get('token'));
    const state = keyState(store);
    unlocked = state === 'shell' || state === 'insecure' || isKeyHeld();
    sealed = state === 'touch-id';
  } catch {
    // An invalid server URL shows up as logged out.
  }
  let host = server;
  try {
    host = new URL(server).host;
  } catch {
    // keep as is
  }
  return {
    server: host,
    email: config.email ?? null,
    org: config.org?.name ?? null,
    project: config.project?.name ?? null,
    loggedIn,
    unlocked,
    sealed,
  };
}
