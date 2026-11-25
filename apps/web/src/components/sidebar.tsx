'use client';

import type { Org } from '@crypwt/shared';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { orgPath, projectPath, useOrgs } from '@/lib/org-context';
import { useVault } from '@/lib/vault-context';
import { NewOrgDialog, NewProjectDialog } from './create-dialogs';
import {
  ActivityIcon,
  CheckIcon,
  ChevronsUpDownIcon,
  EyeOffIcon,
  FolderIcon,
  LockIcon,
  LogOutIcon,
  PlusIcon,
  SettingsIcon,
  ShieldCheckIcon,
  ShieldIcon,
  UserIcon,
  UsersIcon,
} from './icons';
import { Avatar, Badge, cx } from './ui';

/** Stands in for the avatar of the personal vault org. */
function PersonalMark({ size = 'md' }: { size?: 'sm' | 'md' }) {
  return (
    <span
      className={cx(
        'flex shrink-0 items-center justify-center rounded-md border border-line-strong bg-raised text-muted',
        size === 'sm' ? 'size-5' : 'size-7',
      )}
      aria-hidden
    >
      <LockIcon width={size === 'sm' ? 11 : 14} height={size === 'sm' ? 11 : 14} />
    </span>
  );
}

function OrgSwitcher({ onNewOrg, onNavigate }: { onNewOrg: () => void; onNavigate: () => void }) {
  const { orgs, currentOrg } = useOrgs();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent | KeyboardEvent) => {
      if (
        event instanceof KeyboardEvent
          ? event.key === 'Escape'
          : !ref.current?.contains(event.target as Node)
      ) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, [open]);

  // The personal vault always comes first.
  const sorted = orgs && [...orgs.filter((o) => o.personal), ...orgs.filter((o) => !o.personal)];

  const choose = (org: Org) => {
    setOpen(false);
    onNavigate();
    router.push(orgPath(org.id));
  };

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2.5 rounded-lg border border-line bg-surface px-2.5 py-2 text-left transition-colors hover:border-line-strong hover:bg-raised"
      >
        {currentOrg?.personal ? (
          <PersonalMark />
        ) : currentOrg ? (
          <Avatar name={currentOrg.name} />
        ) : (
          <span className="size-7" />
        )}
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13px] font-semibold">
            {currentOrg?.name ?? 'No organization'}
          </span>
          <span className="block text-[11px] text-muted">
            {currentOrg
              ? currentOrg.personal
                ? 'Only you'
                : currentOrg.role === 'owner'
                  ? 'Owner'
                  : 'Member'
              : 'Create one to start'}
          </span>
        </span>
        <ChevronsUpDownIcon className="shrink-0 text-muted" />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute inset-x-0 top-full z-30 mt-1 overflow-hidden rounded-lg border border-line-strong bg-raised py-1 shadow-xl"
        >
          <p className="px-3 pb-1 pt-1.5 text-[11px] font-semibold uppercase tracking-wider text-faint">
            Organizations
          </p>
          <div className="max-h-64 overflow-y-auto">
            {sorted?.map((org) => (
              <button
                key={org.id}
                role="menuitem"
                type="button"
                onClick={() => choose(org)}
                className="flex w-full items-center gap-2.5 px-3 py-1.5 text-left text-[13px] hover:bg-hover"
              >
                {org.personal ? <PersonalMark size="sm" /> : <Avatar name={org.name} size="sm" />}
                <span className="min-w-0 flex-1 truncate">{org.name}</span>
                {org.personal && <Badge>Personal</Badge>}
                {org.id === currentOrg?.id && <CheckIcon className="text-accent" />}
              </button>
            ))}
          </div>
          <div className="my-1 border-t border-line" />
          <button
            role="menuitem"
            type="button"
            onClick={() => {
              setOpen(false);
              onNewOrg();
            }}
            className="flex w-full items-center gap-2.5 px-3 py-1.5 text-left text-[13px] text-muted hover:bg-hover hover:text-fg"
          >
            <PlusIcon />
            New organization
          </button>
        </div>
      )}
    </div>
  );
}

function NavItem({
  href,
  icon,
  children,
  exact,
  onNavigate,
  trailing,
}: {
  href: string;
  icon: ReactNode;
  children: ReactNode;
  exact?: boolean;
  onNavigate: () => void;
  trailing?: ReactNode;
}) {
  const pathname = usePathname();
  const active = exact ? pathname === href : pathname === href || pathname.startsWith(`${href}/`);
  return (
    <Link
      href={href}
      onClick={onNavigate}
      aria-current={active ? 'page' : undefined}
      className={cx(
        'group flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors',
        active ? 'bg-raised text-fg' : 'text-muted hover:bg-surface hover:text-fg',
      )}
    >
      <span
        className={cx('shrink-0', active ? 'text-accent' : 'text-faint group-hover:text-muted')}
      >
        {icon}
      </span>
      <span className="min-w-0 flex-1 truncate">{children}</span>
      {trailing}
    </Link>
  );
}

export function Sidebar({ onNavigate }: { onNavigate: () => void }) {
  const { state, lock, logout } = useVault();
  const { currentOrg, projects } = useOrgs();
  const [newOrg, setNewOrg] = useState(false);
  const [newProject, setNewProject] = useState(false);
  const email = state.status === 'unlocked' ? state.account.email : '';
  const isAdmin = state.status === 'unlocked' && state.account.isAdmin;

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 shrink-0 items-center px-4">
        <span className="text-[15px] font-bold tracking-tight">crypwt</span>
      </div>

      <div className="px-3">
        <OrgSwitcher onNewOrg={() => setNewOrg(true)} onNavigate={onNavigate} />
      </div>

      <nav className="mt-4 flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-3 pb-4">
        {currentOrg && (
          <div className="space-y-0.5">
            <NavItem
              href={orgPath(currentOrg.id)}
              exact
              icon={<FolderIcon />}
              onNavigate={onNavigate}
            >
              Projects
            </NavItem>
            {currentOrg.role === 'owner' && !currentOrg.personal && (
              <NavItem
                href={orgPath(currentOrg.id, '/members')}
                icon={<UsersIcon />}
                onNavigate={onNavigate}
                trailing={<span className="text-[11px] text-faint">{currentOrg.memberCount}</span>}
              >
                Members
              </NavItem>
            )}
            {!currentOrg.personal && (
              <NavItem
                href={orgPath(currentOrg.id, '/audit')}
                icon={<ActivityIcon />}
                onNavigate={onNavigate}
              >
                Audit log
              </NavItem>
            )}
            <NavItem
              href={orgPath(currentOrg.id, '/settings')}
              icon={<SettingsIcon />}
              onNavigate={onNavigate}
            >
              Organization settings
            </NavItem>
          </div>
        )}

        {currentOrg && (
          <div>
            <div className="mb-1 flex items-center justify-between px-2.5">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                Projects
              </span>
              <button
                type="button"
                onClick={() => setNewProject(true)}
                aria-label="New project"
                title="New project"
                className="rounded p-0.5 text-faint hover:bg-raised hover:text-fg"
              >
                <PlusIcon width={14} height={14} />
              </button>
            </div>
            <div className="space-y-0.5">
              {projects?.map((project) => (
                <NavItem
                  key={project.id}
                  href={projectPath(project)}
                  onNavigate={onNavigate}
                  icon={
                    project.access === 'org_owner' ? (
                      <EyeOffIcon width={14} height={14} />
                    ) : (
                      <span className="flex size-4 items-center justify-center">
                        <span className="size-1.5 rounded-full bg-current" />
                      </span>
                    )
                  }
                  trailing={
                    project.access === 'member' && project.status === 'pending_key' ? (
                      <span title="Waiting for the key" className="size-1.5 rounded-full bg-warn" />
                    ) : undefined
                  }
                >
                  {project.name}
                </NavItem>
              ))}
              {projects?.length === 0 && (
                <p className="px-2.5 py-1 text-[12px] text-faint">No projects yet.</p>
              )}
            </div>
          </div>
        )}
      </nav>

      <div className="shrink-0 border-t border-line p-3">
        {isAdmin && (
          <NavItem href="/admin" icon={<ShieldIcon />} onNavigate={onNavigate}>
            Instance admin
          </NavItem>
        )}
        <NavItem href="/health" icon={<ShieldCheckIcon />} onNavigate={onNavigate}>
          Password health
        </NavItem>
        <NavItem href="/settings" icon={<UserIcon />} onNavigate={onNavigate}>
          <span className="block truncate">{email}</span>
        </NavItem>
        <div className="mt-1 grid grid-cols-2 gap-1">
          <button
            type="button"
            onClick={lock}
            className="flex items-center justify-center gap-2 rounded-md px-2 py-1.5 text-[12px] font-medium text-muted hover:bg-surface hover:text-fg"
          >
            <LockIcon width={14} height={14} />
            Lock
          </button>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex items-center justify-center gap-2 rounded-md px-2 py-1.5 text-[12px] font-medium text-muted hover:bg-surface hover:text-fg"
          >
            <LogOutIcon width={14} height={14} />
            Log out
          </button>
        </div>
      </div>

      <NewOrgDialog open={newOrg} onClose={() => setNewOrg(false)} />
      {currentOrg && (
        <NewProjectDialog org={currentOrg} open={newProject} onClose={() => setNewProject(false)} />
      )}
    </div>
  );
}
