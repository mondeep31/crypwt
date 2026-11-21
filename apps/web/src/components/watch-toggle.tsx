'use client';

import type { Project } from '@crypwt/shared';
import { useState } from 'react';
import { BellIcon } from '@/components/icons';
import { Button, cx } from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

/** Project header toggle: email me when someone else changes this project. */
export function WatchToggle({ project }: { project: Project }) {
  const [watching, setWatching] = useState(project.watching === true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function toggle() {
    setBusy(true);
    setError('');
    try {
      if (watching) await api.projects.unwatch(project.id);
      else await api.projects.watch(project.id);
      setWatching(!watching);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Button
      variant="ghost"
      type="button"
      aria-pressed={watching}
      disabled={busy}
      title={
        error ||
        (watching
          ? 'You get an email when someone else changes this project'
          : 'Get an email when someone else changes this project')
      }
      onClick={() => void toggle()}
      className={cx(
        'gap-1.5 text-[13px] font-medium',
        watching && 'text-accent hover:text-accent',
        error && 'text-danger',
      )}
    >
      <BellIcon width={14} height={14} fill={watching ? 'currentColor' : 'none'} />
      {watching ? 'Watching' : 'Watch'}
    </Button>
  );
}
