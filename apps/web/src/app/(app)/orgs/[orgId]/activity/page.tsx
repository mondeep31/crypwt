'use client';

import type { AuditEntry } from '@crypwt/shared';
import { useEffect, useState } from 'react';
import { AuditList } from '@/components/members-tab';
import { ErrorText, Muted, PageHeader } from '@/components/ui';
import { useOrg } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';

export default function OrgActivityPage() {
  const org = useOrg();
  const [entries, setEntries] = useState<AuditEntry[]>();
  const [error, setError] = useState('');

  useEffect(() => {
    if (org.role !== 'owner') return;
    api.orgs.audit(org.id).then(
      (r) => setEntries(r.entries),
      (e) => setError(errorMessage(e)),
    );
  }, [org.id, org.role]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Activity"
        description={`The last 200 events across ${org.name} and its projects.`}
      />
      {org.role !== 'owner' && <Muted>Only org owners can see the organization log.</Muted>}
      <ErrorText>{error}</ErrorText>
      {entries && <AuditList entries={entries} />}
    </div>
  );
}
