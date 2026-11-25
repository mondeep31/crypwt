'use client';

import { ApiError, type Org } from '@crypwt/shared';
import Link from 'next/link';
import { useEffect, useState, type ReactNode } from 'react';
import { AlertIcon, BuildingIcon } from '@/components/icons';
import { Callout, EmptyState, ErrorText } from '@/components/ui';
import { orgPath, useOrgs } from '@/lib/org-context';
import { api } from '@/lib/vault-context';

/**
 * When the org requires two-factor login and this account has none, the server refuses
 * almost everything in it with `mfa_required`. One cheap probe tells the pages why.
 */
function useMfaBlock(org: Org | undefined): string | null {
  const [blocked, setBlocked] = useState<{ orgId: string; message: string } | null>(null);
  const orgId = org?.id;
  const required = org?.policy.require2fa === true;
  useEffect(() => {
    if (!orgId || !required) return;
    let cancelled = false;
    api.orgs.templates(orgId).then(
      () => !cancelled && setBlocked(null),
      (error: unknown) => {
        if (cancelled) return;
        const mfa = error instanceof ApiError && error.code === 'mfa_required';
        setBlocked(mfa ? { orgId, message: error.message } : null);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [orgId, required]);
  return required && blocked && blocked.orgId === orgId ? blocked.message : null;
}

export default function OrgLayout({ children }: { children: ReactNode }) {
  const { orgs, currentOrg, error } = useOrgs();
  const mfaBlock = useMfaBlock(currentOrg);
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
  return (
    <div key={currentOrg.id}>
      {mfaBlock && (
        <Callout tone="warn" icon={<AlertIcon width={16} height={16} />} className="mb-6">
          <p className="font-semibold">Two-factor login required</p>
          <p>
            {currentOrg.name} only opens for accounts with an authenticator app or a passkey. Turn
            one on in{' '}
            <Link href="/settings" className="font-semibold underline">
              account settings
            </Link>
            , then come back.
            {currentOrg.role === 'owner' && (
              <>
                {' '}
                As an owner you can also change this rule in{' '}
                <Link
                  href={orgPath(currentOrg.id, '/settings')}
                  className="font-semibold underline"
                >
                  organization settings
                </Link>
                .
              </>
            )}
          </p>
        </Callout>
      )}
      {children}
    </div>
  );
}
