'use client';

import type { Project } from '@crypwt/shared';
import Link from 'next/link';
import { useMemo, useState } from 'react';
import { NewProjectDialog } from '@/components/create-dialogs';
import {
  EyeOffIcon,
  FolderIcon,
  KeyIcon,
  PlusIcon,
  SearchIcon,
  UsersIcon,
} from '@/components/icons';
import { Badge, Button, EmptyState, Input, PageHeader } from '@/components/ui';
import { projectPath, useOrg, useOrgs } from '@/lib/org-context';

function ProjectCard({ project }: { project: Project }) {
  const managed = project.access === 'org_owner';
  return (
    <Link
      href={projectPath(project)}
      className="group flex flex-col rounded-lg border border-line bg-surface p-4 transition-colors hover:border-line-strong hover:bg-raised"
    >
      <div className="flex items-start justify-between gap-3">
        <span className="flex min-w-0 items-center gap-2.5">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line-strong bg-bg text-muted group-hover:text-fg">
            {managed ? <EyeOffIcon /> : <FolderIcon />}
          </span>
          <span className="truncate font-semibold">{project.name}</span>
        </span>
        {managed ? (
          <Badge title="You manage this project as org owner but cannot read its secrets">
            manage only
          </Badge>
        ) : project.status === 'pending_key' ? (
          <Badge tone="warn">awaiting key</Badge>
        ) : (
          <Badge tone={project.role === 'owner' ? 'accent' : 'neutral'}>{project.role}</Badge>
        )}
      </div>
      <p className="mt-2 line-clamp-2 min-h-[2.5em] text-[13px] text-muted">
        {project.description || <span className="text-faint">No description</span>}
      </p>
      <div className="mt-3 flex items-center gap-4 border-t border-line pt-3 text-[12px] text-muted">
        <span className="flex items-center gap-1.5">
          <KeyIcon width={13} height={13} />
          {project.secretCount} {project.secretCount === 1 ? 'secret' : 'secrets'}
        </span>
        <span className="flex items-center gap-1.5">
          <UsersIcon width={13} height={13} />
          {project.memberCount} {project.memberCount === 1 ? 'member' : 'members'}
        </span>
      </div>
    </Link>
  );
}

export default function OrgOverview() {
  const org = useOrg();
  const { projects } = useOrgs();
  const [creating, setCreating] = useState(false);
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return projects;
    return projects?.filter(
      (p) => p.name.toLowerCase().includes(needle) || p.description.toLowerCase().includes(needle),
    );
  }, [projects, query]);

  const mine = filtered?.filter((p) => p.access === 'member') ?? [];
  const managed = filtered?.filter((p) => p.access === 'org_owner') ?? [];

  return (
    <div className="space-y-8">
      <PageHeader
        title={org.name}
        badges={<Badge tone={org.role === 'owner' ? 'accent' : 'neutral'}>{org.role}</Badge>}
        description={`${org.projectCount} ${org.projectCount === 1 ? 'project' : 'projects'} · ${org.memberCount} ${org.memberCount === 1 ? 'member' : 'members'}`}
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <PlusIcon />
            New project
          </Button>
        }
      />

      {projects && projects.length > 0 && (
        <div className="relative max-w-sm">
          <SearchIcon className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
          <Input
            type="search"
            aria-label="Search projects"
            placeholder="Search projects"
            className="pl-9"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      )}

      {projects && projects.length === 0 && (
        <EmptyState
          icon={<FolderIcon />}
          title="No projects yet"
          action={
            <Button variant="primary" onClick={() => setCreating(true)}>
              <PlusIcon />
              New project
            </Button>
          }
        >
          A project holds secrets and has its own members. Anyone in {org.name} can start one.
        </EmptyState>
      )}

      {mine.length > 0 && (
        <section className="space-y-3">
          {managed.length > 0 && (
            <h2 className="text-[13px] font-semibold text-muted">Your projects</h2>
          )}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {mine.map((project) => (
              <ProjectCard key={project.id} project={project} />
            ))}
          </div>
        </section>
      )}

      {managed.length > 0 && (
        <section className="space-y-3">
          <div>
            <h2 className="text-[13px] font-semibold text-muted">Other projects in {org.name}</h2>
            <p className="text-[12px] text-faint">
              You manage these as org owner. Their secrets stay readable only by their members.
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {managed.map((project) => (
              <ProjectCard key={project.id} project={project} />
            ))}
          </div>
        </section>
      )}

      {filtered && filtered.length === 0 && projects && projects.length > 0 && (
        <p className="text-[13px] text-muted">No project matches “{query}”.</p>
      )}

      <NewProjectDialog org={org} open={creating} onClose={() => setCreating(false)} />
    </div>
  );
}
