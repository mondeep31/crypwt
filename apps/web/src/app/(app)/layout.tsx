'use client';

import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import { ConfirmProvider } from '@/components/dialog';
import { MenuIcon, ShieldIcon, XIcon } from '@/components/icons';
import { Sidebar } from '@/components/sidebar';
import { Button, cx } from '@/components/ui';
import { OrgProvider, useOrgs } from '@/lib/org-context';
import { errorMessage, useVault } from '@/lib/vault-context';

/** Shares an agent created while the account, or the project's org, wants them confirmed by hand. */
function PendingShares() {
  const { pendingShares, approveShare, declineShare } = useVault();
  const { refresh } = useOrgs();
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  if (pendingShares.length === 0) return null;

  return (
    <div className="mb-6 overflow-hidden rounded-lg border border-warn/30 bg-warn-soft">
      <p className="flex items-center gap-2 border-b border-warn/20 px-4 py-2 text-[12px] font-semibold text-warn">
        <ShieldIcon width={14} height={14} />
        Agent shares waiting for your approval
      </p>
      <div className="divide-y divide-warn/10">
        {pendingShares.map((request) => {
          const key = `${request.projectId}:${request.userId}`;
          const act = (action: typeof approveShare) => async () => {
            setBusy(key);
            setError('');
            try {
              await action(request);
              await refresh();
            } catch (caught) {
              setError(errorMessage(caught));
            } finally {
              setBusy('');
            }
          };
          return (
            <div key={key} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <p className="text-[13px]">
                An agent shared <span className="font-semibold">{request.projectName}</span> with{' '}
                <span className="font-semibold">{request.email}</span> as {request.role}.
                {request.confirmRequired && (
                  <span className="text-muted"> Its organization requires approval.</span>
                )}
              </p>
              <div className="flex gap-2">
                <Button onClick={act(declineShare)} disabled={busy === key}>
                  Decline
                </Button>
                <Button variant="primary" onClick={act(approveShare)} busy={busy === key}>
                  Approve
                </Button>
              </div>
            </div>
          );
        })}
      </div>
      {error && <p className="px-4 py-2 text-[13px] text-danger">{error}</p>}
    </div>
  );
}

function Shell({ children }: { children: ReactNode }) {
  const [drawer, setDrawer] = useState(false);
  const pathname = usePathname();
  const { currentOrg } = useOrgs();

  // Close the drawer on navigation and lock page scroll while it is open.
  useEffect(() => setDrawer(false), [pathname]);
  useEffect(() => {
    document.body.style.overflow = drawer ? 'hidden' : '';
    return () => {
      document.body.style.overflow = '';
    };
  }, [drawer]);

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[260px_1fr]">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-dvh border-r border-line bg-sidebar md:block">
        <Sidebar onNavigate={() => undefined} />
      </aside>

      {/* Mobile top bar and drawer */}
      <div className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-line bg-bg/90 px-4 backdrop-blur md:hidden">
        <button
          type="button"
          onClick={() => setDrawer(true)}
          aria-label="Open navigation"
          className="-ml-1 rounded-md p-1.5 text-muted hover:bg-raised hover:text-fg"
        >
          <MenuIcon width={18} height={18} />
        </button>
        <span className="text-[15px] font-bold tracking-tight">crypwt</span>
        {currentOrg && (
          <span className="ml-auto max-w-[45%] truncate text-[12px] text-muted">
            {currentOrg.name}
          </span>
        )}
      </div>
      <div
        className={cx(
          'fixed inset-0 z-40 md:hidden',
          drawer ? 'pointer-events-auto' : 'pointer-events-none',
        )}
        aria-hidden={!drawer}
      >
        <div
          onClick={() => setDrawer(false)}
          className={cx(
            'absolute inset-0 bg-black/60 transition-opacity',
            drawer ? 'opacity-100' : 'opacity-0',
          )}
        />
        <aside
          role="dialog"
          aria-modal="true"
          aria-label="Navigation"
          className={cx(
            'absolute inset-y-0 left-0 w-[280px] max-w-[85vw] border-r border-line bg-sidebar shadow-2xl transition-transform',
            drawer ? 'translate-x-0' : '-translate-x-full',
          )}
        >
          <button
            type="button"
            onClick={() => setDrawer(false)}
            aria-label="Close navigation"
            className="absolute right-3 top-3.5 rounded-md p-1 text-muted hover:bg-raised hover:text-fg"
          >
            <XIcon />
          </button>
          {drawer && <Sidebar onNavigate={() => setDrawer(false)} />}
        </aside>
      </div>

      <main className="min-w-0">
        <div className="mx-auto w-full max-w-5xl px-4 pb-24 pt-6 sm:px-8 md:pt-10">
          <PendingShares />
          {children}
        </div>
      </main>
    </div>
  );
}

export default function AppLayout({ children }: { children: ReactNode }) {
  const { state } = useVault();
  const router = useRouter();

  useEffect(() => {
    if (state.status === 'anonymous') router.replace('/login');
    if (state.status === 'locked') router.replace('/unlock');
  }, [state.status, router]);

  if (state.status !== 'unlocked') return null;

  return (
    <OrgProvider>
      <ConfirmProvider>
        <Shell>{children}</Shell>
      </ConfirmProvider>
    </OrgProvider>
  );
}
