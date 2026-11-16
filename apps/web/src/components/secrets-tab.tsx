'use client';

import { parseTotp, totp, totpSecondsRemaining } from '@crypwt/crypto';
import {
  isSensitive,
  roleAtLeast,
  secretType,
  type DecryptedSecret,
  type Project,
  type SecretMeta,
} from '@crypwt/shared';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';
import { SecretEditor } from './secret-editor';
import { Button, CopyButton, ErrorText, Muted, Panel, SecretValue } from './ui';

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
  const [secret, setSecret] = useState<DecryptedSecret>();
  const [editing, setEditing] = useState(false);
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
    if (!window.confirm(`Delete "${meta.label}" and its history?`)) return;
    try {
      await api.secrets.remove(project.id, meta.id);
      onChanged();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  if (error)
    return (
      <div className="px-4 pb-4">
        <ErrorText>{error}</ErrorText>
      </div>
    );
  if (!secret)
    return (
      <div className="px-4 pb-4">
        <Muted>Decrypting</Muted>
      </div>
    );

  if (editing) {
    return (
      <div className="px-4 pb-4">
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
    <div className="space-y-4 px-4 pb-4">
      {secret.type === 'totp' && secret.payload.fields.seed && (
        <TotpCode seed={secret.payload.fields.seed} />
      )}
      <dl className="space-y-3">
        {Object.entries(secret.payload.fields).map(([key, value]) => (
          <div key={key} className="grid gap-1 sm:grid-cols-[140px_1fr]">
            <dt className="text-[12px] font-medium text-muted">{labelFor(key)}</dt>
            <dd className="min-w-0">
              <SecretValue value={value} sensitive={isSensitive(secret.type, key)} />
            </dd>
          </div>
        ))}
      </dl>
      <div className="flex items-center justify-between">
        <span className="text-[12px] text-faint">
          Version {secret.version} · updated {new Date(secret.updatedAt).toLocaleDateString()}
        </span>
        {canWrite && (
          <div className="flex gap-4">
            <Button variant="ghost" onClick={() => setEditing(true)}>
              Edit
            </Button>
            <Button variant="ghost" className="hover:text-danger" onClick={() => void remove()}>
              Delete
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

export function SecretsTab({ project }: { project: Project }) {
  const [secrets, setSecrets] = useState<SecretMeta[]>();
  const [open, setOpen] = useState<string>();
  const [adding, setAdding] = useState(false);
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

  return (
    <div className="space-y-4">
      {!active && (
        <Muted>Your access is recorded. Values unlock once a project admin is next online.</Muted>
      )}
      {canWrite && !adding && (
        <div className="flex justify-end">
          <Button variant="primary" onClick={() => setAdding(true)}>
            New secret
          </Button>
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
      {secrets && secrets.length === 0 && !adding && <Muted>No secrets in this project.</Muted>}
      {secrets && secrets.length > 0 && (
        <Panel className="divide-y divide-line">
          {secrets.map((meta) => (
            <div key={meta.id}>
              <button
                type="button"
                disabled={!active}
                aria-expanded={open === meta.id}
                onClick={() => setOpen(open === meta.id ? undefined : meta.id)}
                className="flex w-full items-center justify-between gap-4 px-4 py-3.5 text-left transition-colors enabled:hover:bg-raised"
              >
                <span className="truncate font-semibold">{meta.label}</span>
                <span className="shrink-0 text-[13px] text-muted">
                  {secretType(meta.type).name}
                </span>
              </button>
              {open === meta.id && (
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
          ))}
        </Panel>
      )}
    </div>
  );
}
