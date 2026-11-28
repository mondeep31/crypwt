import type { ApiClient, Org, Project } from '@crypwt/shared';
import { CliError, interactive, select } from './prompt';
import { findOrg, findProject } from './session';
import { readConfig } from './store';

/**
 * Where a guided command acts. Flags and `CRYPWT_ORG`/`CRYPWT_PROJECT` win; otherwise, with
 * a person at the terminal, the org and then the project are picked from a list, starting
 * on the selected ones. Without a terminal, the selection is used as other commands do.
 */
export async function pickOrg(api: ApiClient, reference?: string): Promise<Org> {
  if (reference || process.env.CRYPWT_ORG || !interactive()) return findOrg(api, reference);
  const { orgs } = await api.orgs.list();
  if (orgs.length === 0) {
    throw new CliError('you are not in any organization yet, run: crypwt org create <name>');
  }
  const current = readConfig().org?.id;
  const initial = Math.max(
    0,
    orgs.findIndex((o) => o.id === current),
  );
  return select(
    'Workspace',
    orgs.map((o) => ({
      label: o.name,
      hint: [o.personal ? 'personal' : o.role, `${o.projectCount} projects`].join(' · '),
      value: o,
    })),
    initial,
  );
}

export async function pickProject(
  api: ApiClient,
  options: { org?: string; project?: string } = {},
): Promise<Project> {
  if (options.project || process.env.CRYPWT_PROJECT) return findProject(api, options.project);
  if (!interactive()) return findProject(api);
  const org = await pickOrg(api, options.org);
  const projects = (await api.projects.list(org.id)).projects.filter(
    (p) => p.orgId === org.id && p.access === 'member',
  );
  if (projects.length === 0) {
    throw new CliError(
      `no projects you are a member of in ${org.name}, run: crypwt project create <name>`,
    );
  }
  const current = readConfig().project?.id;
  return select(
    'Project',
    projects.map((p) => ({ label: p.name, hint: p.role ?? undefined, value: p })),
    Math.max(
      0,
      projects.findIndex((p) => p.id === current),
    ),
  );
}
