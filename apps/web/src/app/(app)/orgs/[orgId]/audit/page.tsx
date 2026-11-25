'use client';

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useCallback } from 'react';
import { AuditLog, type AuditFilterState } from '@/components/audit-log';
import { PageHeader } from '@/components/ui';
import { useOrg } from '@/lib/org-context';

/** Filters live in the URL, so a filtered view can be linked to and survives a reload. */
function OrgAudit() {
  const org = useOrg();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const filters: AuditFilterState = {
    project: params.get('project') ?? undefined,
    deleted: params.get('deleted') ?? undefined,
    user: params.get('user') ?? undefined,
  };

  const setFilters = useCallback(
    (next: AuditFilterState) => {
      const search = new URLSearchParams();
      for (const [key, value] of Object.entries(next)) if (value) search.set(key, value);
      const query = search.toString();
      router.replace(query ? `${pathname}?${query}` : pathname, { scroll: false });
    },
    [router, pathname],
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit log"
        description={
          org.role === 'owner'
            ? `Everything recorded in ${org.name} and its projects, including deleted ones.`
            : `What you did in ${org.name}, from the dashboard, the CLI and your agents. Owners see everyone's activity.`
        }
      />
      <AuditLog orgId={org.id} filters={filters} onFiltersChange={setFilters} />
    </div>
  );
}

export default function OrgAuditPage() {
  return (
    <Suspense>
      <OrgAudit />
    </Suspense>
  );
}
