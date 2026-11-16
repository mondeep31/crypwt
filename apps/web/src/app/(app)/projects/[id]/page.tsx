'use client';

import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { ErrorText } from '@/components/ui';
import { projectPath } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';

/** Old project links (before organizations) still work: they forward to the new address. */
export default function LegacyProjectRedirect() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [error, setError] = useState('');

  useEffect(() => {
    api.projects.get(id).then(
      (project) => router.replace(projectPath(project)),
      (caught) => setError(errorMessage(caught)),
    );
  }, [id, router]);

  if (!error) return null;
  return (
    <div className="space-y-4">
      <ErrorText>{error}</ErrorText>
      <Link href="/projects" className="text-[13px] text-muted hover:text-fg">
        Back to projects
      </Link>
    </div>
  );
}
