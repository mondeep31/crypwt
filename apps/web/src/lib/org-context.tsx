'use client';

import type { Org, Project } from '@crypwt/shared';
import { useParams } from 'next/navigation';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { api, errorMessage, useVault } from './vault-context';

const LAST_ORG_KEY = 'crypwt:last-org';

/** Remembered per browser only as a convenience; storage may be unavailable. */
export function rememberedOrg(): string | null {
  try {
    return window.localStorage.getItem(LAST_ORG_KEY);
  } catch {
    return null;
  }
}

function rememberOrg(orgId: string): void {
  try {
    window.localStorage.setItem(LAST_ORG_KEY, orgId);
  } catch {
    // Private mode or blocked storage: nothing to remember.
  }
}

interface OrgContextValue {
  orgs: Org[] | undefined;
  /** The org in the URL, else the last one used, else the first. */
  currentOrg: Org | undefined;
  /** Projects of the current org. */
  projects: Project[] | undefined;
  error: string;
  refresh(): Promise<void>;
}

const OrgContext = createContext<OrgContextValue | null>(null);

export function useOrgs(): OrgContextValue {
  const value = useContext(OrgContext);
  if (!value) throw new Error('OrgProvider is missing');
  return value;
}

/** For pages under /orgs/[orgId], whose layout renders only once the org is known. */
export function useOrg(): Org {
  const { currentOrg } = useOrgs();
  if (!currentOrg) throw new Error('organization is not loaded');
  return currentOrg;
}

export function orgPath(orgId: string, rest = ''): string {
  return `/orgs/${orgId}${rest}`;
}

export function projectPath(project: Pick<Project, 'id' | 'orgId'>): string {
  return orgPath(project.orgId, `/projects/${project.id}`);
}

export function OrgProvider({ children }: { children: ReactNode }) {
  const params = useParams<{ orgId?: string }>();
  const [orgs, setOrgs] = useState<Org[]>();
  const [projects, setProjects] = useState<Project[]>();
  const [projectsOrg, setProjectsOrg] = useState<string>();
  const [error, setError] = useState('');

  const currentOrg = useMemo(() => {
    if (!orgs) return undefined;
    const wanted = params.orgId ?? rememberedOrg();
    return orgs.find((o) => o.id === wanted) ?? (params.orgId ? undefined : orgs[0]);
  }, [orgs, params.orgId]);

  useEffect(() => {
    if (currentOrg) rememberOrg(currentOrg.id);
  }, [currentOrg]);

  const loadOrgs = useCallback(async () => {
    try {
      setOrgs((await api.orgs.list()).orgs);
      setError('');
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }, []);

  const loadProjects = useCallback(async (orgId: string) => {
    try {
      const { projects: list } = await api.projects.list(orgId);
      setProjects(list);
      setProjectsOrg(orgId);
      setError('');
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }, []);

  useEffect(() => {
    void loadOrgs();
  }, [loadOrgs]);

  const currentOrgId = currentOrg?.id;
  useEffect(() => {
    if (currentOrgId) void loadProjects(currentOrgId);
  }, [currentOrgId, loadProjects]);

  const refresh = useCallback(async () => {
    await loadOrgs();
    if (currentOrgId) await loadProjects(currentOrgId);
  }, [loadOrgs, loadProjects, currentOrgId]);

  // The vault may set up the personal vault project just after the lists first loaded.
  const { orgsVersion } = useVault();
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  useEffect(() => {
    if (orgsVersion > 0) void refreshRef.current();
  }, [orgsVersion]);

  const value = useMemo<OrgContextValue>(
    () => ({
      orgs,
      currentOrg,
      // Never show one org's projects under another while the new list loads.
      projects: projectsOrg === currentOrgId ? projects : undefined,
      error,
      refresh,
    }),
    [orgs, currentOrg, projects, projectsOrg, currentOrgId, error, refresh],
  );

  return <OrgContext.Provider value={value}>{children}</OrgContext.Provider>;
}
