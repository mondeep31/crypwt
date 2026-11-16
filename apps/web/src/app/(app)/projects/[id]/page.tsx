'use client';

import { roleAtLeast, type Project } from '@crypwt/shared';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { useCallback, useEffect, useState } from 'react';
import { ActivityTab, MembersTab } from '@/components/members-tab';
import { SecretsTab } from '@/components/secrets-tab';
import { Badge, Button, ErrorText } from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

type Tab = 'secrets' | 'members' | 'activity';

export default function ProjectPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [project, setProject] = useState<Project>();
  const [tab, setTab] = useState<Tab>('secrets');
  const [error, setError] = useState('');

  const load = useCallback(() => {
    api.projects.get(id).then(setProject, (e) => setError(errorMessage(e)));
  }, [id]);
  useEffect(load, [load]);

  async function remove() {
    if (!project) return;
    if (
      window.prompt(`Type the project name to delete it and every secret in it.`) !== project.name
    )
      return;
    try {
      await api.projects.remove(project.id);
      router.replace('/projects');
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  if (error && !project) {
    return (
      <div className="space-y-4">
        <ErrorText>{error}</ErrorText>
        <Link href="/projects" className="text-[13px] text-muted hover:text-fg">
          Back to projects
        </Link>
      </div>
    );
  }
  if (!project) return null;

  const tabs: Tab[] = ['secrets', 'members'];
  if (project.status === 'active' && roleAtLeast(project.role, 'admin')) tabs.push('activity');

  return (
    <div className="space-y-6">
      <div>
        <Link href="/projects" className="text-[13px] text-muted hover:text-fg">
          Projects
        </Link>
        <div className="mt-1 flex items-center justify-between gap-4">
          <h1 className="flex min-w-0 items-center gap-3 text-xl font-semibold tracking-tight">
            <span className="truncate">{project.name}</span>
            <Badge>{project.role}</Badge>
          </h1>
          {project.role === 'owner' && (
            <Button variant="ghost" className="hover:text-danger" onClick={() => void remove()}>
              Delete project
            </Button>
          )}
        </div>
      </div>

      <div role="tablist" className="flex gap-6 border-b border-line text-[13px] font-semibold">
        {tabs.map((name) => (
          <button
            key={name}
            role="tab"
            aria-selected={tab === name}
            onClick={() => setTab(name)}
            className={`-mb-px border-b pb-2.5 capitalize ${
              tab === name ? 'border-fg text-fg' : 'border-transparent text-muted hover:text-fg'
            }`}
          >
            {name}
          </button>
        ))}
      </div>

      <ErrorText>{error}</ErrorText>
      {tab === 'secrets' && <SecretsTab key={project.keyVersion} project={project} />}
      {tab === 'members' && (
        <MembersTab
          project={project}
          onChanged={() => {
            // Leaving removes access to this page; otherwise pick up the rotated key version.
            api.projects.get(id).then(setProject, () => router.replace('/projects'));
          }}
        />
      )}
      {tab === 'activity' && <ActivityTab project={project} />}
    </div>
  );
}
