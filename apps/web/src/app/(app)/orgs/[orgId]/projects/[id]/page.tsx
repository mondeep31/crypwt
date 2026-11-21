'use client';

import { canManageProject, type Project } from '@crypwt/shared';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { useCallback, useEffect, useState } from 'react';
import { HealthPanel } from '@/components/health-panel';
import { ActivityIcon, EyeOffIcon } from '@/components/icons';
import { ImportButton } from '@/components/import-dialog';
import { MembersTab } from '@/components/members-tab';
import { ProjectSettings } from '@/components/project-settings';
import { SecretsTab } from '@/components/secrets-tab';
import { Badge, Callout, ErrorText, PageHeader, Tabs } from '@/components/ui';
import { WatchToggle } from '@/components/watch-toggle';
import { orgPath, useOrg, useOrgs } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';

type Tab = 'secrets' | 'members' | 'settings';

export default function ProjectPage() {
  const { id } = useParams<{ id: string }>();
  const org = useOrg();
  const { refresh } = useOrgs();
  const router = useRouter();
  const [project, setProject] = useState<Project>();
  const [tab, setTab] = useState<Tab>();
  const [error, setError] = useState('');
  const [imports, setImports] = useState(0);

  const load = useCallback(() => {
    api.projects.get(id).then(setProject, (e) => setError(errorMessage(e)));
  }, [id]);
  useEffect(load, [load]);

  // A project opened under the wrong org in the URL moves to the right one.
  useEffect(() => {
    if (project && project.orgId !== org.id) {
      router.replace(orgPath(project.orgId, `/projects/${project.id}`));
    }
  }, [project, org.id, router]);

  if (error && !project) {
    return (
      <div className="space-y-4">
        <ErrorText>{error}</ErrorText>
        <Link href={orgPath(org.id)} className="text-[13px] text-muted hover:text-fg">
          Back to {org.name}
        </Link>
      </div>
    );
  }
  if (!project) return null;

  const member = project.access === 'member';
  const canManage = canManageProject(project.role, project.orgRole);
  const tabs: { id: Tab; label: string; count?: number }[] = [];
  if (member) tabs.push({ id: 'secrets', label: 'Secrets', count: project.secretCount });
  // A personal vault project is never shared, so it has no members to manage.
  if (!project.personal) tabs.push({ id: 'members', label: 'Members', count: project.memberCount });
  const canRead = member && project.status === 'active';
  // Readers get the tab too, for exporting.
  if (canManage || canRead) tabs.push({ id: 'settings', label: 'Settings' });
  const canImport = canRead && (project.role === 'owner' || project.role === 'editor');
  const current = tab && tabs.some((t) => t.id === tab) ? tab : tabs[0]!.id;

  const changed = () => {
    // Leaving removes access to this page; otherwise pick up the rotated key version.
    api.projects.get(id).then(setProject, () => router.replace(orgPath(org.id)));
    void refresh();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        crumbs={
          <>
            <Link href={orgPath(org.id)} className="hover:text-fg">
              {org.name}
            </Link>
            <span className="text-faint">/</span>
            <span className="truncate">Projects</span>
          </>
        }
        title={project.name}
        badges={
          member ? (
            <Badge tone={project.role === 'owner' ? 'accent' : 'neutral'}>{project.role}</Badge>
          ) : (
            <Badge>org owner</Badge>
          )
        }
        description={project.description || undefined}
        actions={
          <>
            {/* Only you can change a personal vault, so there is nothing to watch. */}
            {canImport && (
              <ImportButton
                project={project}
                onImported={() => {
                  setImports((n) => n + 1);
                  load();
                }}
              />
            )}
            {member && !project.personal && <WatchToggle key={project.id} project={project} />}
            {/* The audit log is org-wide and for org owners; this opens it on this project. */}
            {project.orgRole === 'owner' && !project.personal && (
              <Link
                href={orgPath(org.id, `/audit?project=${project.id}`)}
                className="flex items-center gap-1.5 text-[13px] font-medium text-muted hover:text-fg"
              >
                <ActivityIcon width={14} height={14} />
                Audit log
              </Link>
            )}
          </>
        }
      />

      {!member && (
        <Callout icon={<EyeOffIcon />}>
          <p className="font-semibold text-fg">You manage this project but cannot read it</p>
          <p className="mt-0.5">
            As an owner of {org.name} you can rename it, change who has access and delete it.
            Secrets are encrypted to project members only. To read them, ask a project owner to add
            you.
          </p>
        </Callout>
      )}
      {member && project.status === 'pending_key' && (
        <Callout tone="warn">
          Your access is recorded. Secrets unlock once a project owner is next online and hands you
          the key.
        </Callout>
      )}
      {project.needsRotation && (
        <Callout tone="warn">
          A member was removed. The project key is replaced automatically the next time a project
          owner opens crypwt.
        </Callout>
      )}

      <Tabs tabs={tabs} value={current} onChange={setTab} />

      <ErrorText>{error}</ErrorText>
      {current === 'secrets' && project.wrappedProjectKey && project.secretCount > 0 && (
        <HealthPanel key={`health-${project.keyVersion}:${imports}`} project={project} />
      )}
      {current === 'secrets' && (
        <SecretsTab key={`${project.keyVersion}:${imports}`} project={project} />
      )}
      {current === 'members' && <MembersTab project={project} onChanged={changed} />}
      {current === 'settings' && <ProjectSettings project={project} onChanged={setProject} />}
    </div>
  );
}
