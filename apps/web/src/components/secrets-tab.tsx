'use client';

import { parseTotp, totp, totpSecondsRemaining } from '@crypwt/crypto';
import {
  formatDotenv,
  isSensitive,
  roleAtLeast,
  secretType,
  sshKeySummary,
  type DecryptedSecret,
  type Project,
  type SecretMeta,
  type SshKeySummary,
} from '@crypwt/shared';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';
import { Attachments } from './attachments';
import { useConfirm } from './dialog';
import {
  AlertIcon,
  ChevronRightIcon,
  KeyIcon,
  PaperclipIcon,
  PlusIcon,
  SearchIcon,
  SecretTypeIcon,
} from './icons';
import { SecretEditor } from './secret-editor';
import { ShareLinkDialog } from './share-dialog';
import {
  Badge,
  Button,
  Callout,
  CopyButton,
  cx,
  EmptyState,
  ErrorText,
  Input,
  Muted,
  Panel,
  SecretValue,
  timeAgo,
} from './ui';

/** Algorithm, fingerprint and advice for a stored SSH key. */
export function SshKeyBadge({ summary }: { summary: SshKeySummary }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-muted">
      <span className="shrink-0 rounded bg-raised px-1 py-px text-fg">{summary.label}</span>
      {summary.encrypted && <span className="shrink-0 text-faint">encrypted</span>}
      {summary.fingerprint && (
        <span className="truncate" title={summary.fingerprint}>
          {summary.fingerprint}
        </span>
      )}
    </span>
  );
}

function SshKeyPanel({ fields }: { fields: Record<string, string> }) {
  const summary = useMemo(() => sshKeySummary(fields), [fields]);
  if (!summary) {
    return (
      <Callout tone="danger" icon={<AlertIcon />}>
        The stored private key could not be read. Edit the secret to replace it.
      </Callout>
    );
  }
  return (
    <div className="space-y-2 rounded-md border border-line bg-bg p-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px]">
        <span className="font-semibold">{summary.label}</span>
        <span className="text-muted">
          {summary.format === 'openssh' ? 'OpenSSH' : summary.format.toUpperCase()} format
        </span>
        <span className="text-muted">
          {summary.encrypted ? 'passphrase-protected' : 'no passphrase'}
        </span>
      </div>
      {summary.fingerprint && (
        <div className="flex items-center gap-3">
          <code className="min-w-0 flex-1 truncate font-mono text-[12px]">
            {summary.fingerprint}
          </code>
          <CopyButton value={summary.fingerprint} label="Copy fingerprint" />
        </div>
      )}
      {!fields.public_key && summary.publicKey && (
        <div className="flex items-center gap-3">
          <code className="min-w-0 flex-1 truncate font-mono text-[12px] text-muted">
            {summary.publicKey}
          </code>
          <CopyButton value={summary.publicKey} label="Copy public key" />
        </div>
      )}
      {summary.warning && <p className="text-[12px] text-warn">{summary.warning}</p>}
    </div>
  );
}

/** Copies every variable at once, as a .env file that parses back to the same values. */
export function EnvCopyBar({ fields }: { fields: Record<string, string> }) {
  const count = Object.keys(fields).length;
  const file = useMemo(() => formatDotenv(fields), [fields]);
  return (
    <div className="flex items-center justify-between gap-3 rounded-md border border-line bg-bg px-3 py-2">
      <span className="text-[12px] text-muted">
        {count} {count === 1 ? 'variable' : 'variables'}
      </span>
      <CopyButton value={file} label="Copy .env" />
    </div>
  );
}

/** A live one-time code, computed in the browser from the decrypted seed. */
function TotpCode({ seed }: { seed: string }) {
  const config = useMemo(() => {
    try {
      return parseTotp(seed);
    } catch {
      return null;
    }
  }, [seed]);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  if (!config) return <ErrorText>The stored seed is not valid.</ErrorText>;

  const code = totp(config, now);
  const half = Math.ceil(code.length / 2);
  return (
    <div className="flex items-center gap-4">
      <span className="font-mono text-2xl font-semibold tracking-widest">
        {code.slice(0, half)} {code.slice(half)}
      </span>
      <span className="w-8 text-[13px] tabular-nums text-muted">
        {totpSecondsRemaining(config.period, now)}s
      </span>
      <CopyButton value={code} />
    </div>
  );
}

function SecretDetail({
  project,
  meta,
  canWrite,
  onChanged,
}: {
  project: Project;
  meta: SecretMeta;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { vault } = useUnlocked();
  const confirm = useConfirm();
  const [secret, setSecret] = useState<DecryptedSecret>();
  const [editing, setEditing] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    vault.readSecret(project, meta.id).then(
      (value) => !cancelled && setSecret(value),
      (caught) => !cancelled && setError(errorMessage(caught)),
    );
    return () => {
      cancelled = true;
    };
  }, [vault, project, meta.id, meta.version]);

  async function remove() {
    const ok = await confirm({
      title: `Delete ${meta.label}?`,
      body: 'The secret and every earlier version of it are deleted for all members.',
      confirmLabel: 'Delete secret',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.secrets.remove(project.id, meta.id);
      onChanged();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  if (error)
    return (
      <div className="border-t border-line px-4 py-4">
        <ErrorText>{error}</ErrorText>
      </div>
    );
  if (!secret)
    return (
      <div className="border-t border-line px-4 py-4">
        <Muted>Decrypting</Muted>
      </div>
    );

  if (editing) {
    return (
      <div className="border-t border-line p-4">
        <SecretEditor
          project={project}
          existing={secret}
          onCancel={() => setEditing(false)}
          onDone={() => {
            setEditing(false);
            onChanged();
          }}
        />
      </div>
    );
  }

  const definition = secretType(secret.type);
  const labelFor = (key: string) => definition.fields.find((f) => f.key === key)?.label ?? key;
  return (
    <div className="space-y-4 border-t border-line bg-bg/40 px-4 py-4">
      {secret.type === 'totp' && secret.payload.fields.seed && (
        <TotpCode seed={secret.payload.fields.seed} />
      )}
      {secret.type === 'ssh_key' && <SshKeyPanel fields={secret.payload.fields} />}
      {secret.type === 'env' && <EnvCopyBar fields={secret.payload.fields} />}
      <dl className="space-y-3">
        {Object.entries(secret.payload.fields).map(([key, value]) => (
          <div key={key} className="grid items-start gap-1 sm:grid-cols-[140px_1fr]">
            <dt className="text-[12px] font-medium text-muted">{labelFor(key)}</dt>
            <dd className="min-w-0">
              <SecretValue value={value} sensitive={isSensitive(secret.type, key)} />
            </dd>
          </div>
        ))}
      </dl>
      {secret.payload.notes && (
        <p className="whitespace-pre-wrap text-[13px] text-muted">{secret.payload.notes}</p>
      )}
      <Attachments project={project} secretId={meta.id} canWrite={canWrite} onChanged={onChanged} />
      <div className="flex items-center justify-between border-t border-line pt-3">
        <span className="text-[12px] text-faint">
          Version {secret.version} · updated {new Date(secret.updatedAt).toLocaleDateString()}
        </span>
        <div className="flex gap-4">
          <Button variant="ghost" onClick={() => setSharing(true)}>
            Share link
          </Button>
          {canWrite && (
            <>
              <Button variant="ghost" onClick={() => setEditing(true)}>
                Edit
              </Button>
              <Button variant="ghost" className="hover:text-danger" onClick={() => void remove()}>
                Delete
              </Button>
            </>
          )}
        </div>
      </div>
      <ShareLinkDialog
        project={project}
        secret={meta}
        open={sharing}
        onClose={() => setSharing(false)}
      />
    </div>
  );
}

export function SecretsTab({ project }: { project: Project }) {
  const { vault } = useUnlocked();
  const [secrets, setSecrets] = useState<SecretMeta[]>();
  const [sshKeys, setSshKeys] = useState<Record<string, SshKeySummary | null>>({});
  const [open, setOpen] = useState<string>();
  const [adding, setAdding] = useState(false);
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');

  const active = project.status === 'active';
  const canWrite = active && roleAtLeast(project.role, 'editor');

  const load = useCallback(() => {
    api.secrets.list(project.id).then(
      (r) => setSecrets(r.secrets),
      (e) => setError(errorMessage(e)),
    );
  }, [project.id]);
  useEffect(load, [load]);

  // SSH key fingerprints need the decrypted key, so they are worked out here in the browser.
  const sshVersions = secrets
    ?.filter((s) => s.type === 'ssh_key')
    .map((s) => `${s.id}:${s.version}`)
    .join(',');
  useEffect(() => {
    if (!active || !sshVersions) return;
    let cancelled = false;
    vault.readAll(project, 'ssh_key').then(
      (decrypted) => {
        if (cancelled) return;
        setSshKeys(
          Object.fromEntries(decrypted.map((s) => [s.id, sshKeySummary(s.payload.fields)])),
        );
      },
      () => undefined,
    );
    return () => {
      cancelled = true;
    };
  }, [vault, project, active, sshVersions]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return secrets;
    return secrets?.filter(
      (s) =>
        s.label.toLowerCase().includes(needle) ||
        secretType(s.type).name.toLowerCase().includes(needle),
    );
  }, [secrets, query]);

  return (
    <div className="space-y-4">
      {secrets && secrets.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative w-full max-w-xs">
            <SearchIcon className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
            <Input
              type="search"
              aria-label="Search secrets"
              placeholder="Search secrets"
              className="pl-9"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          {canWrite && !adding && (
            <Button variant="primary" onClick={() => setAdding(true)}>
              <PlusIcon />
              New secret
            </Button>
          )}
        </div>
      )}
      {adding && (
        <SecretEditor
          project={project}
          onCancel={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            load();
          }}
        />
      )}
      <ErrorText>{error}</ErrorText>

      {secrets && secrets.length === 0 && !adding && (
        <EmptyState
          icon={<KeyIcon />}
          title="No secrets yet"
          action={
            canWrite && (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <PlusIcon />
                New secret
              </Button>
            )
          }
        >
          Passwords, API keys, .env files, SSH keys and MFA seeds. Everything is encrypted in this
          browser before it is sent.
        </EmptyState>
      )}

      {filtered && filtered.length > 0 && (
        <Panel className="overflow-hidden">
          <div className="hidden grid-cols-[1fr_9rem_8rem_1.25rem] gap-4 border-b border-line px-4 py-2 text-[11px] font-semibold uppercase tracking-wider text-faint sm:grid">
            <span>Name</span>
            <span>Type</span>
            <span>Updated</span>
            <span />
          </div>
          <div className="divide-y divide-line">
            {filtered.map((meta) => {
              const expanded = open === meta.id;
              const ssh = sshKeys[meta.id];
              return (
                <div key={meta.id}>
                  <button
                    type="button"
                    disabled={!active}
                    aria-expanded={expanded}
                    onClick={() => setOpen(expanded ? undefined : meta.id)}
                    className={cx(
                      'grid w-full grid-cols-[1fr_auto] items-center gap-4 px-4 py-3 text-left transition-colors enabled:hover:bg-raised sm:grid-cols-[1fr_9rem_8rem_1.25rem]',
                      expanded && 'bg-raised',
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-3">
                      <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line-strong bg-bg text-muted">
                        <SecretTypeIcon type={meta.type} />
                      </span>
                      <span className="min-w-0">
                        <span className="flex items-center gap-2">
                          <span className="truncate font-semibold">{meta.label}</span>
                          {(meta.attachmentCount ?? 0) > 0 && (
                            <span
                              className="flex shrink-0 items-center gap-0.5 text-[11px] text-faint"
                              title={`${meta.attachmentCount} attached file${meta.attachmentCount === 1 ? '' : 's'}`}
                            >
                              <PaperclipIcon width={12} height={12} />
                              {meta.attachmentCount}
                            </span>
                          )}
                        </span>
                        {ssh && (
                          <span className="block">
                            <SshKeyBadge summary={ssh} />
                          </span>
                        )}
                        {ssh?.warning && (
                          <span className="block text-[11px] text-warn">{ssh.warning}</span>
                        )}
                      </span>
                    </span>
                    <span className="hidden text-[13px] text-muted sm:block">
                      {secretType(meta.type).name}
                    </span>
                    <span
                      className="hidden text-[13px] text-muted sm:block"
                      title={new Date(meta.updatedAt).toLocaleString()}
                    >
                      {timeAgo(meta.updatedAt)}
                    </span>
                    <ChevronRightIcon
                      className={cx(
                        'text-faint transition-transform',
                        expanded && 'rotate-90 text-fg',
                      )}
                    />
                  </button>
                  {expanded && (
                    <SecretDetail
                      project={project}
                      meta={meta}
                      canWrite={canWrite}
                      onChanged={() => {
                        load();
                      }}
                    />
                  )}
                </div>
              );
            })}
          </div>
        </Panel>
      )}
      {filtered && filtered.length === 0 && secrets && secrets.length > 0 && (
        <p className="text-[13px] text-muted">No secret matches “{query}”.</p>
      )}
      {secrets && !canWrite && active && secrets.length > 0 && (
        <p className="text-[12px] text-faint">
          <Badge>{project.role}</Badge> You can read secrets in this project but not change them.
        </p>
      )}
    </div>
  );
}
