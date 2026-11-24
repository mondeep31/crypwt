import {
  analyzeSecrets,
  describeFinding,
  type DecryptedSecret,
  type Project,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { info, out, table } from '../prompt';
import { findProject, openVault } from '../session';

const ISSUE_NAMES = { breached: 'breached', weak: 'weak', reused: 'reused', stale: 'rotate' };

export function registerHealthCommands(program: Command): void {
  program
    .command('health')
    .description(
      'check passwords for weakness, reuse, breaches and overdue rotation, on this machine',
    )
    .option('-p, --project <name>', 'check this project instead of the selected one')
    .option('-a, --all', 'check every project you can read, in every organization')
    .action(async (options: { project?: string; all?: boolean }) => {
      const vault = await openVault('check password health');
      const { api } = vault;
      const { orgs } = await api.orgs.list();
      const projects: Project[] = options.all
        ? (await api.projects.list()).projects.filter(
            (p) => p.access === 'member' && p.status === 'active' && p.wrappedProjectKey,
          )
        : [await findProject(api, options.project ?? program.opts<{ project?: string }>().project)];

      const projectOf = new Map<string, Project>();
      const secrets: DecryptedSecret[] = [];
      for (const project of projects) {
        for (const secret of await vault.readAll(project)) {
          secrets.push(secret);
          projectOf.set(secret.id, project);
        }
      }
      const breachCheck = new Map(orgs.map((o) => [o.id, o.policy.breachCheck]));
      const report = await analyzeSecrets(secrets, {
        breachCheck: (s) => breachCheck.get(projectOf.get(s.id)!.orgId) === true,
      });

      const many = projects.length > 1;
      const rows = report.findings.flatMap((finding) => {
        const project = projectOf.get(finding.secretId)!;
        return describeFinding(finding).map(({ issue, detail }) => [
          ...(many ? [project.name] : []),
          finding.label,
          ISSUE_NAMES[issue],
          detail,
        ]);
      });
      if (rows.length > 0) {
        out(table(rows, [...(many ? ['PROJECT'] : []), 'LABEL', 'ISSUE', 'DETAIL']));
        out('');
      }

      const { summary } = report;
      out(
        `${summary.checked} secrets checked in ${projects.length} project${projects.length === 1 ? '' : 's'}: ` +
          `${summary.breached} breached, ${summary.weak} weak, ${summary.reused} reused, ${summary.stale} due for rotation`,
      );
      const off = orgs.filter(
        (o) => !o.policy.breachCheck && projects.some((p) => p.orgId === o.id),
      );
      if (off.length > 0) {
        info(
          `breach check is off for ${off.map((o) => o.name).join(', ')}; an org owner can turn it on in organization settings`,
        );
      }
      if (summary.breachError) info(`breach check failed: ${summary.breachError}`);
    });
}
