'use client';

import type { AuditEntry, AuditFilters, AuditQuery } from '@crypwt/shared';
import { useEffect, useRef, useState } from 'react';
import { api, errorMessage } from '@/lib/vault-context';
import { ActivityIcon } from './icons';
import { Button, EmptyState, ErrorText, Muted, Panel, Select, timeAgo } from './ui';

/** The audit log filters, as they appear in the page URL. */
export interface AuditFilterState {
  /** A live project's id. */
  project?: string;
  /** A deleted project's name: its events no longer carry an id. */
  deleted?: string;
  /** The acting user's id. */
  user?: string;
}

function toQuery(filters: AuditFilterState): AuditQuery {
  return { projectId: filters.project, projectName: filters.deleted, actorId: filters.user };
}

/** Select values: projects by id, deleted projects by name, under distinct prefixes. */
const projectValue = (filters: AuditFilterState) =>
  filters.project ? `id:${filters.project}` : filters.deleted ? `deleted:${filters.deleted}` : '';

function FilterBar({
  options,
  filters,
  onChange,
}: {
  options: AuditFilters | undefined;
  filters: AuditFilterState;
  onChange: (next: AuditFilterState) => void;
}) {
  const live = options?.projects.filter((p) => !p.deleted) ?? [];
  const deleted = options?.projects.filter((p) => p.deleted) ?? [];
  const active = Boolean(filters.project || filters.deleted || filters.user);

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        aria-label="Filter by project"
        className="w-full sm:w-56"
        value={projectValue(filters)}
        onChange={(e) => {
          const [kind, ...rest] = e.target.value.split(':');
          const value = rest.join(':');
          onChange({
            user: filters.user,
            project: kind === 'id' ? value : undefined,
            deleted: kind === 'deleted' ? value : undefined,
          });
        }}
      >
        <option value="">All projects</option>
        {live.map((p) => (
          <option key={p.id} value={`id:${p.id}`}>
            {p.name}
          </option>
        ))}
        {deleted.length > 0 && (
          <optgroup label="Deleted projects">
            {deleted.map((p) => (
              <option key={p.name} value={`deleted:${p.name}`}>
                {p.name}
              </option>
            ))}
          </optgroup>
        )}
        {/* A filter from the URL whose project is not in the list still shows as chosen. */}
        {filters.project && !live.some((p) => p.id === filters.project) && (
          <option value={`id:${filters.project}`}>Unknown project</option>
        )}
      </Select>
      <Select
        aria-label="Filter by person"
        className="w-full sm:w-64"
        value={filters.user ?? ''}
        onChange={(e) => onChange({ ...filters, user: e.target.value || undefined })}
      >
        <option value="">Everyone</option>
        {options?.actors.map((a) => (
          <option key={a.id} value={a.id}>
            {a.email}
          </option>
        ))}
        {filters.user && !options?.actors.some((a) => a.id === filters.user) && (
          <option value={filters.user}>Unknown person</option>
        )}
      </Select>
      {active && (
        <Button variant="ghost" onClick={() => onChange({})}>
          Clear filters
        </Button>
      )}
    </div>
  );
}

function FilterLink({ children, onClick }: { children: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="rounded-sm underline-offset-2 hover:text-fg hover:underline"
    >
      {children}
    </button>
  );
}

function AuditRows({
  entries,
  onFilter,
}: {
  entries: AuditEntry[];
  onFilter: (patch: AuditFilterState) => void;
}) {
  return (
    <Panel className="divide-y divide-line">
      {entries.map((entry) => (
        <div
          key={entry.id}
          className="grid gap-x-4 gap-y-0.5 px-4 py-2.5 text-[13px] sm:grid-cols-[1fr_auto]"
        >
          <p className="min-w-0 truncate">
            <span className="font-mono text-[12px]">{entry.action}</span>
            {entry.projectName && (
              <span className="text-muted">
                {' in '}
                <FilterLink
                  onClick={() =>
                    onFilter(
                      entry.projectId
                        ? { project: entry.projectId, deleted: undefined }
                        : { project: undefined, deleted: entry.projectName! },
                    )
                  }
                >
                  {entry.projectName}
                </FilterLink>
                {!entry.projectId && ' (deleted)'}
              </span>
            )}
            {entry.target && <span className="text-muted"> · {entry.target}</span>}
          </p>
          <p
            className="text-muted sm:text-right"
            title={new Date(entry.createdAt).toLocaleString()}
          >
            {entry.actorId && entry.actorEmail ? (
              <FilterLink onClick={() => onFilter({ user: entry.actorId! })}>
                {entry.actorEmail}
              </FilterLink>
            ) : entry.via === 'link' ? (
              'someone with the link'
            ) : (
              'deleted user'
            )}{' '}
            · {entry.via} · {timeAgo(entry.createdAt)}
          </p>
        </div>
      ))}
    </Panel>
  );
}

/** An org's audit log, newest first, filtered by project and person, loaded a page at a time. */
export function AuditLog({
  orgId,
  filters,
  onFiltersChange,
}: {
  orgId: string;
  filters: AuditFilterState;
  onFiltersChange: (next: AuditFilterState) => void;
}) {
  const [options, setOptions] = useState<AuditFilters>();
  const [entries, setEntries] = useState<AuditEntry[]>();
  const [cursor, setCursor] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState('');
  // Answers to an earlier filter can arrive after a later one; only the latest is shown.
  const generation = useRef(0);
  const { project, deleted, user } = filters;

  useEffect(() => {
    api.orgs.auditFilters(orgId).then(setOptions, (e) => setError(errorMessage(e)));
  }, [orgId]);

  useEffect(() => {
    const current = ++generation.current;
    setEntries(undefined);
    setCursor(null);
    setError('');
    api.orgs.audit(orgId, toQuery({ project, deleted, user })).then(
      (page) => {
        if (current !== generation.current) return;
        setEntries(page.entries);
        setCursor(page.nextCursor);
      },
      (e) => current === generation.current && setError(errorMessage(e)),
    );
  }, [orgId, project, deleted, user]);

  async function loadMore() {
    if (!cursor) return;
    const current = generation.current;
    setLoadingMore(true);
    try {
      const page = await api.orgs.audit(orgId, {
        ...toQuery({ project, deleted, user }),
        before: cursor,
      });
      if (current !== generation.current) return;
      setEntries((shown) => [...(shown ?? []), ...page.entries]);
      setCursor(page.nextCursor);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setLoadingMore(false);
    }
  }

  const filtered = Boolean(project || deleted || user);
  return (
    <div className="space-y-4">
      <FilterBar options={options} filters={filters} onChange={onFiltersChange} />
      <ErrorText>{error}</ErrorText>
      {!entries && !error && <Muted>Loading</Muted>}
      {entries && entries.length === 0 && (
        <EmptyState icon={<ActivityIcon />} title={filtered ? 'No matching events' : 'Nothing yet'}>
          {filtered ? 'Nothing was recorded for this project or person.' : undefined}
        </EmptyState>
      )}
      {entries && entries.length > 0 && (
        <AuditRows
          entries={entries}
          onFilter={(patch) => onFiltersChange({ ...filters, ...patch })}
        />
      )}
      {cursor && (
        <div className="flex justify-center">
          <Button onClick={() => void loadMore()} busy={loadingMore}>
            Load older events
          </Button>
        </div>
      )}
    </div>
  );
}
