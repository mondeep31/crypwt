'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { NewOrgDialog } from '@/components/create-dialogs';
import { BuildingIcon, PlusIcon } from '@/components/icons';
import { Button, EmptyState, ErrorText, PageHeader } from '@/components/ui';
import { orgPath, useOrgs } from '@/lib/org-context';

/** Entry point after sign-in: opens the last used organization, or helps create the first. */
export default function Home() {
  const { orgs, currentOrg, error } = useOrgs();
  const router = useRouter();
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (currentOrg) router.replace(orgPath(currentOrg.id));
  }, [currentOrg, router]);

  if (error) return <ErrorText>{error}</ErrorText>;
  if (!orgs || orgs.length > 0) return null;

  return (
    <div className="space-y-8">
      <PageHeader title="Welcome to crypwt" />
      <EmptyState
        icon={<BuildingIcon />}
        title="Create your first organization"
        action={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <PlusIcon />
            New organization
          </Button>
        }
      >
        Organizations hold your projects. Org owners manage every project in them; reading a
        project&apos;s secrets still needs membership of that project.
      </EmptyState>
      <NewOrgDialog open={creating} onClose={() => setCreating(false)} />
    </div>
  );
}
