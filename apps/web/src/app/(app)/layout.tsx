'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import { Button, Panel } from '@/components/ui';
import { errorMessage, useVault } from '@/lib/vault-context';

function NavLink({ href, children }: { href: string; children: ReactNode }) {
  const active = usePathname().startsWith(href);
  return (
    <Link href={href} className={active ? 'text-fg' : 'text-muted hover:text-fg'}>
      {children}
    </Link>
  );
}

/** Shares an agent created while the account is set to confirm them by hand. */
function PendingShares() {
  const { pendingShares, approveShare, declineShare } = useVault();
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  if (pendingShares.length === 0) return null;

  return (
    <Panel className="mb-8 divide-y divide-line">
      {pendingShares.map((request) => {
        const key = `${request.projectId}:${request.userId}`;
        const act = (action: typeof approveShare) => async () => {
          setBusy(key);
          setError('');
          try {
            await action(request);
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
      {error && <p className="px-4 py-2 text-[13px] text-danger">{error}</p>}
    </Panel>
  );
}

export default function AppLayout({ children }: { children: ReactNode }) {
  const { state, lock, logout } = useVault();
  const router = useRouter();

  useEffect(() => {
    if (state.status === 'anonymous') router.replace('/login');
    if (state.status === 'locked') router.replace('/unlock');
  }, [state.status, router]);

  if (state.status !== 'unlocked') return null;

  return (
    <div className="mx-auto w-full max-w-3xl px-5">
      <header className="flex h-14 items-center justify-between text-[13px] font-medium">
        <nav className="flex items-center gap-6">
          <Link href="/projects" className="text-[15px] font-bold tracking-tight">
            crypwt
          </Link>
          <NavLink href="/projects">Projects</NavLink>
          <NavLink href="/settings">Settings</NavLink>
        </nav>
        <div className="flex items-center gap-5 text-muted">
          <span className="hidden sm:inline">{state.account.email}</span>
          <button onClick={lock} className="hover:text-fg">
            Lock
          </button>
          <button onClick={() => void logout()} className="hover:text-fg">
            Log out
          </button>
        </div>
      </header>
      <main className="pb-24 pt-8">
        <PendingShares />
        {children}
      </main>
    </div>
  );
}
