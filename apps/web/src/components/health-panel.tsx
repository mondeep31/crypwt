'use client';

import {
  analyzeSecrets,
  describeFinding,
  HEALTH_ISSUES,
  type HealthFinding,
  type HealthIssue,
  type HealthReport,
  type Org,
  type Project,
} from '@crypwt/shared';
import { useState } from 'react';
import { useOrgs } from '@/lib/org-context';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { ShieldCheckIcon } from './icons';
import { Button, Callout, cx, ErrorText, Muted, Panel } from './ui';

const ISSUE_LABELS: Record<HealthIssue, string> = {
  breached: 'Breached',
  weak: 'Weak',
  reused: 'Reused',
  stale: 'Due for rotation',
};

const ISSUE_TONES: Record<HealthIssue, string> = {
  breached: 'border-danger/30 bg-danger-soft text-danger',
  weak: 'border-warn/30 bg-warn-soft text-warn',
  reused: 'border-warn/30 bg-warn-soft text-warn',
  stale: 'border-accent/30 bg-accent-soft text-accent',
};

export function countIssues(findings: HealthFinding[]): Record<HealthIssue, number> {
  return {
    breached: findings.filter((f) => f.breached).length,
    weak: findings.filter((f) => f.weak).length,
    reused: findings.filter((f) => f.reused).length,
    stale: findings.filter((f) => f.stale).length,
  };
}

/** Counts per issue as chips; a chip opens the list of secrets it applies to. */
export function HealthFindings({
  findings,
  breachCheck,
}: {
  findings: HealthFinding[];
  breachCheck: boolean;
}) {
  const [open, setOpen] = useState<HealthIssue | null>(null);
  const counts = countIssues(findings);

  if (findings.length === 0) {
    return <p className="text-[13px] text-ok">No issues found.</p>;
  }

  const shown = open ? findings.filter((f) => f[open]) : [];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {HEALTH_ISSUES.filter((issue) => issue !== 'breached' || breachCheck).map((issue) => (
          <button
            key={issue}
            type="button"
            aria-expanded={open === issue}
            disabled={counts[issue] === 0}
            onClick={() => setOpen((current) => (current === issue ? null : issue))}
            className={cx(
              'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[12px] font-medium transition-colors',
              counts[issue] === 0 ? 'cursor-default border-line text-faint' : ISSUE_TONES[issue],
              open === issue && 'ring-1 ring-current',
            )}
          >
            <span className="font-semibold tabular-nums">{counts[issue]}</span>
            {ISSUE_LABELS[issue]}
          </button>
        ))}
      </div>
      {open && (
        <ul className="divide-y divide-line rounded-md border border-line">
          {shown.map((finding) => (
            <li key={finding.secretId} className="flex flex-wrap gap-x-3 px-3 py-2 text-[13px]">
              <span className="font-medium text-fg">{finding.label}</span>
              <span className="min-w-0 text-muted">
                {describeFinding(finding).find((line) => line.issue === open)?.detail}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function BreachCheckOff({ orgs }: { orgs: Org[] }) {
  if (orgs.length === 0) return null;
  const names = orgs.every((o) => o.personal) ? '' : ` for ${orgs.map((o) => o.name).join(', ')}`;
  return (
    <Muted>Breach check off{names} — an org owner can turn it on in organization settings.</Muted>
  );
}

/** Password health of one project, analysed on this device when asked. */
export function HealthPanel({ project }: { project: Project }) {
  const { vault } = useUnlocked();
  const { orgs } = useOrgs();
  const org = orgs?.find((o) => o.id === project.orgId);
  const breachCheck = org?.policy.breachCheck ?? false;
  const [report, setReport] = useState<HealthReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function run() {
    setBusy(true);
    setError('');
    try {
      const secrets = await vault.readAll(project);
      setReport(await analyzeSecrets(secrets, { breachCheck }));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel className="space-y-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <ShieldCheckIcon className="shrink-0 text-muted" />
          <div className="min-w-0">
            <p className="text-[13px] font-semibold">Password health</p>
            <p className="text-[12px] text-muted">
              {report
                ? `${report.summary.checked} secrets checked on this device`
                : 'Checks for weak, reused, breached and overdue secrets on this device.'}
            </p>
          </div>
        </div>
        <Button busy={busy} onClick={() => void run()}>
          {report ? 'Check again' : 'Check password health'}
        </Button>
      </div>
      <ErrorText>{error}</ErrorText>
      {report && (
        <>
          <HealthFindings findings={report.findings} breachCheck={breachCheck} />
          {report.summary.breachError && (
            <Callout tone="warn">Breach check failed: {report.summary.breachError}</Callout>
          )}
        </>
      )}
      {org && !breachCheck && <BreachCheckOff orgs={[org]} />}
    </Panel>
  );
}
