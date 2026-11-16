'use client';

import type { Project } from '@crypwt/shared';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Badge, Button, ErrorText, Input, Muted, Panel } from '@/components/ui';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';

export default function ProjectsPage() {
  const { vault } = useUnlocked();
  const router = useRouter();
  const [projects, setProjects] = useState<Project[]>();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(() => {
    api.projects.list().then(
      (r) => setProjects(r.projects),
      (e) => setError(errorMessage(e)),
    );
  }, []);
  useEffect(load, [load]);

  async function create(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const project = await vault.createProject(name.trim());
      router.push(`/projects/${project.id}`);
    } catch (caught) {
      setError(errorMessage(caught));
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex h-9 items-center justify-between">
        <h1 className="text-xl font-semibold tracking-tight">Projects</h1>
        {!creating && (
          <Button variant="primary" onClick={() => setCreating(true)}>
            New project
          </Button>
        )}
      </div>

      {creating && (
        <form onSubmit={create} className="flex gap-2">
          <Input
            placeholder="Project name"
            required
            autoFocus
            maxLength={80}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Button variant="primary" type="submit" busy={busy}>
            Create
          </Button>
          <Button type="button" onClick={() => setCreating(false)}>
            Cancel
          </Button>
        </form>
      )}
      <ErrorText>{error}</ErrorText>

      {projects && projects.length === 0 && !creating && <Muted>No projects yet.</Muted>}
      {projects && projects.length > 0 && (
        <Panel className="divide-y divide-line">
          {projects.map((project) => (
            <Link
              key={project.id}
              href={`/projects/${project.id}`}
              className="flex items-center justify-between gap-4 px-4 py-3.5 transition-colors hover:bg-raised"
            >
              <span className="flex min-w-0 items-center gap-3">
                <span className="truncate font-semibold">{project.name}</span>
                {project.status === 'pending_key' && <Badge tone="warn">awaiting key</Badge>}
              </span>
              <span className="shrink-0 text-[13px] text-muted">
                {project.secretCount} {project.secretCount === 1 ? 'secret' : 'secrets'} ·{' '}
                {project.role}
              </span>
            </Link>
          ))}
        </Panel>
      )}
    </div>
  );
}
