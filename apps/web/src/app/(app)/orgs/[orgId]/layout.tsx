'use client';

import Link from 'next/link';
import type { ReactNode } from 'react';
import { BuildingIcon } from '@/components/icons';
import { EmptyState, ErrorText } from '@/components/ui';
import { useOrgs } from '@/lib/org-context';

export default function OrgLayout({ children }: { children: ReactNode }) {
  const { orgs, currentOrg, error } = useOrgs();
  if (error && !orgs) return <ErrorText>{error}</ErrorText>;
  if (!orgs) return null;
  if (!currentOrg) {
    return (
      <EmptyState
        icon={<BuildingIcon />}
        title="Organization not found"
        action={
          <Link href="/projects" className="text-[13px] font-semibold text-accent hover:underline">
            Go to your organizations
          </Link>
        }
      >
        It does not exist, or you are not a member of it.
      </EmptyState>
    );
  }
  // Keyed by org so switching orgs resets every page's local state.
  return <div key={currentOrg.id}>{children}</div>;
}
