'use client';

import { canManageProject, type Project } from '@crypwt/shared';
import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { orgPath, useOrgs } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';
import { useConfirm } from './dialog';
import { ExportSection } from './export-section';
import { Button, ErrorText, Field, Input, Muted, Panel, Section } from './ui';

export function ProjectSettings({
  project,
  onChanged,
}: {
  project: Project;
  onChanged: (project: Project) => void;
}) {
  const { refresh } = useOrgs();
  const confirm = useConfirm();
  const router = useRouter();
  const [name, setName] = useState(project.name);
  const [description, setDescription] = useState(project.description);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState('');
  const canManage = canManageProject(project.role, project.orgRole);

  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setSaved(false);
    try {
      const updated = await api.projects.update(project.id, {
        name: name.trim(),
        description: description.trim(),
      });
      onChanged(updated);
      await refresh();
      setSaved(true);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    const ok = await confirm({
      title: `Delete ${project.name}?`,
      body: `Every secret in it and its whole history are deleted for all ${project.memberCount} member(s). This cannot be undone.`,
      confirmLabel: 'Delete project',
      danger: true,
      typeToConfirm: project.name,
    });
    if (!ok) return;
    try {
      await api.projects.remove(project.id);
      await refresh();
      router.replace(orgPath(project.orgId));
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  const canRead = project.access === 'member' && project.status === 'active';
  const exportSection = canRead && <ExportSection project={project} />;
  if (!canManage) {
    return (
      <div className="space-y-10">
        {exportSection}
        <Muted>Only project owners and org owners can change settings.</Muted>
      </div>
    );
  }

  const unchanged = name.trim() === project.name && description.trim() === project.description;
  return (
    <div className="space-y-10">
      <Section title="General">
        <Panel className="p-4">
          <form onSubmit={save} className="space-y-4">
            <Field label="Name">
              <Input
                required
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <Field label="Description" hint="optional">
              <Input
                maxLength={280}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </Field>
            <ErrorText>{error}</ErrorText>
            <div className="flex items-center justify-end gap-3">
              {saved && unchanged && <span className="text-[12px] text-ok">Saved</span>}
              <Button variant="primary" type="submit" busy={busy} disabled={unchanged}>
                Save changes
              </Button>
            </div>
          </form>
        </Panel>
      </Section>

      {exportSection}

      <Section title="Danger zone">
        <Panel className="flex flex-wrap items-center justify-between gap-4 border-danger/30 p-4">
          <div>
            <p className="font-semibold">Delete this project</p>
            <Muted>Removes every secret and version for everyone.</Muted>
          </div>
          <Button variant="danger" onClick={() => void remove()}>
            Delete project
          </Button>
        </Panel>
      </Section>
    </div>
  );
}
