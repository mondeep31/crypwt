'use client';

import {
  analyzeSecrets,
  type DecryptedSecret,
  type HealthFinding,
  type HealthReport,
  type Project,
} from '@crypwt/shared';
import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { BreachCheckOff, countIssues, HealthFindings } from '@/components/health-panel';
import { ShieldCheckIcon } from '@/components/icons';
import { Button, EmptyState, ErrorText, Muted, PageHeader, Panel } from '@/components/ui';
import { projectPath, useOrgs } from '@/lib/org-context';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';

interface Result {
  projects: Project[];
  report: HealthReport;
  /** Which project each analysed secret belongs to. */
  projectOf: Map<string, Project>;
  failed: { project: Project; error: string }[];
}

const readable = (p: Project) =>
  p.access === 'member' && p.status === 'active' && p.wrappedProjectKey !== null;

/** Password health of every project the user can read, analysed together on this device. */
export default function HealthPage() {
  const { vault } = useUnlocked();
  const { orgs } = useOrgs();
  const [result, setResult] = useState<Result>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const run = useCallback(async () => {
    if (!orgs) return;
    setBusy(true);
    setError('');
    try {
      const projects = (await api.projects.list()).projects.filter(readable);
      const policy = new Map(orgs.map((o) => [o.id, o.policy]));
      const projectOf = new Map<string, Project>();
      const secrets: DecryptedSecret[] = [];
      const failed: Result['failed'] = [];
      for (const project of projects) {
        try {
          for (const secret of await vault.readAll(project)) {
            secrets.push(secret);
            projectOf.set(secret.id, project);
          }
        } catch (e) {
          failed.push({ project, error: errorMessage(e) });
        }
      }
      // One pass over everything, so reuse across projects is found too.
      const report = await analyzeSecrets(secrets, {
        breachCheck: (s) => policy.get(projectOf.get(s.id)!.orgId)?.breachCheck === true,
      });
      setResult({ projects, report, projectOf, failed });
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }, [orgs, vault]);

  useEffect(() => {
    // Runs once when the page opens; "Check again" reruns it.
    if (orgs && !result && !busy && !error) void run();
  }, [orgs, result, busy, error, run]);

  const offFor = (orgs ?? []).filter(
    (o) => !o.policy.breachCheck && result?.projects.some((p) => p.orgId === o.id),
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Password health"
        description="Every project you can read, checked on this device. Neither your secrets nor the results are sent to the server."
        actions={
          <Button busy={busy} onClick={() => void run()} disabled={!orgs}>
            Check again
          </Button>
        }
      />
      <ErrorText>{error}</ErrorText>
      {result && <Overview result={result} />}
      {result && <BreachCheckOff orgs={offFor} />}
      {result?.report.summary.breachError && (
        <ErrorText>Breach check failed: {result.report.summary.breachError}</ErrorText>
      )}
      {result?.failed.map(({ project, error: message }) => (
        <ErrorText key={project.id}>
          {project.name}: {message}
        </ErrorText>
      ))}
      {result && result.projects.length === 0 && (
        <EmptyState icon={<ShieldCheckIcon />} title="Nothing to check">
          You are not a member of any project with secrets you can read yet.
        </EmptyState>
      )}
      {result && <ByProject result={result} />}
    </div>
  );
}

function Overview({ result }: { result: Result }) {
  const counts = countIssues(result.report.findings);
  const { checked, affected } = result.report.summary;
  return (
    <Muted>
      {checked} secrets in {result.projects.length} projects checked. {affected} need attention
      {affected > 0 &&
        `: ${counts.breached} breached, ${counts.weak} weak, ${counts.reused} reused, ${counts.stale} due for rotation`}
      .
    </Muted>
  );
}

function ByProject({ result }: { result: Result }) {
  const { report, projectOf } = result;
  // A reused value in another project names that project too.
  const named = (finding: HealthFinding, home: Project): HealthFinding =>
    finding.reused
      ? {
          ...finding,
          reused: {
            ...finding.reused,
            labels: finding.reused.secretIds.map((id, i) => {
              const other = projectOf.get(id);
              const label = finding.reused!.labels[i]!;
              return other && other.id !== home.id ? `${other.name} / ${label}` : label;
            }),
          },
        }
      : finding;

  return (
    <div className="space-y-4">
      {result.projects.map((project) => {
        const findings = report.findings
          .filter((f) => projectOf.get(f.secretId)?.id === project.id)
          .map((f) => named(f, project));
        return (
          <Panel key={project.id} className="space-y-3 p-4">
            <div className="flex items-baseline justify-between gap-3">
              <Link
                href={projectPath(project)}
                className="text-[13px] font-semibold hover:underline"
              >
                {project.name}
              </Link>
              <span className="truncate text-[12px] text-muted">{project.orgName}</span>
            </div>
            <ProjectFindings project={project} findings={findings} />
          </Panel>
        );
      })}
    </div>
  );
}

function ProjectFindings({ project, findings }: { project: Project; findings: HealthFinding[] }) {
  const { orgs } = useOrgs();
  const breachCheck = orgs?.find((o) => o.id === project.orgId)?.policy.breachCheck ?? false;
  return <HealthFindings findings={findings} breachCheck={breachCheck} />;
}
