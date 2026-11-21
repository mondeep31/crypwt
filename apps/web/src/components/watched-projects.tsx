'use client';

import type { WatchedProject } from '@crypwt/shared';
import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { Button, ErrorText, Muted, Panel, Section } from '@/components/ui';
import { orgPath } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';

/** Account settings: projects whose changes are emailed to you. */
export function NotificationsSection() {
  const [watches, setWatches] = useState<WatchedProject[]>();
  const [error, setError] = useState('');
  const load = useCallback(
    () =>
      api.account.watches().then(
        (r) => setWatches(r.watches),
        (e) => setError(errorMessage(e)),
      ),
    [],
  );
  useEffect(() => void load(), [load]);

  async function unwatch(projectId: string) {
    setError('');
    try {
      await api.projects.unwatch(projectId);
      await load();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <Section title="Notifications">
      <Muted>
        Watched projects email you when someone else changes a secret, a member or the project
        itself. Reads are not reported. The email says what changed and who changed it, never a
        value. Watch a project with the bell on its page. Emails are only sent when the server has
        SMTP configured.
      </Muted>
      {watches && watches.length === 0 && <Muted>You are not watching any project.</Muted>}
      {watches && watches.length > 0 && (
        <Panel className="divide-y divide-line">
          {watches.map((w) => (
            <div
              key={w.projectId}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <Link
                href={orgPath(w.orgId, `/projects/${w.projectId}`)}
                className="min-w-0 truncate hover:underline"
              >
                {w.projectName} <span className="text-muted">in {w.orgName}</span>
              </Link>
              <Button variant="ghost" onClick={() => void unwatch(w.projectId)}>
                Unwatch
              </Button>
            </div>
          ))}
        </Panel>
      )}
      <ErrorText>{error}</ErrorText>
    </Section>
  );
}
