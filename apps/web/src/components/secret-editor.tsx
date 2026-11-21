'use client';

import { inspectPrivateKey, inspectPublicKey, parseTotp } from '@crypwt/crypto';
import {
  formatDotenv,
  normalizePayload,
  normalizeTags,
  parseDotenv,
  SECRET_TYPES,
  secretType,
  templateType,
  type DecryptedSecret,
  type Project,
  type SecretPayload,
} from '@crypwt/shared';
import { useMemo, useState, type FormEvent } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { useOrgTemplates } from './org-templates';
import { TagInput } from './tag-input';
import { Button, ErrorText, Field, Input, Panel, Select, Textarea } from './ui';

/** Checks a pasted SSH key as it is typed, so problems show before saving. */
function SshKeyHint({
  field,
  value,
  publicKeyMissing,
  onUsePublic,
}: {
  field: 'private_key' | 'public_key';
  value: string;
  publicKeyMissing: boolean;
  onUsePublic: (publicKey: string) => void;
}) {
  const result = useMemo(() => {
    if (!value.trim()) return null;
    try {
      if (field === 'public_key') {
        const info = inspectPublicKey(value);
        return { ok: true as const, label: info.label, fingerprint: info.fingerprint };
      }
      const info = inspectPrivateKey(value);
      return { ok: true as const, ...info };
    } catch (error) {
      return { ok: false as const, message: (error as Error).message };
    }
  }, [field, value]);

  if (!result) return null;
  if (!result.ok) return <p className="mt-1.5 text-[12px] text-danger">{result.message}</p>;
  const publicKey = 'publicKey' in result ? result.publicKey : null;
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
      <span className="text-ok">✓ {result.label}</span>
      {'encrypted' in result && result.encrypted && (
        <span className="text-warn">passphrase-protected: store the passphrase below</span>
      )}
      {result.fingerprint && (
        <span className="min-w-0 truncate font-mono text-[11px] text-muted">
          {result.fingerprint}
        </span>
      )}
      {publicKeyMissing && publicKey && (
        <button
          type="button"
          onClick={() => onUsePublic(publicKey)}
          className="font-semibold text-accent hover:underline"
        >
          Fill in the public key
        </button>
      )}
    </div>
  );
}

interface Row {
  key: string;
  value: string;
}

/** Same fields, notes, tags and rotation, ignoring key order: saving it again would add an empty version. */
function samePayload(type: string, a: SecretPayload, b: SecretPayload): boolean {
  const canonical = (payload: SecretPayload) => {
    const { fields, notes, tags, rotateAfterDays } = normalizePayload(type, payload);
    return JSON.stringify([
      Object.entries(fields).sort(([x], [y]) => x.localeCompare(y)),
      notes ?? '',
      tags ?? [],
      rotateAfterDays ?? null,
    ]);
  };
  return canonical(a) === canonical(b);
}

function randomPassword(length = 28): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+';
  // Rejection sampling keeps the draw uniform over the alphabet.
  const limit = 256 - (256 % alphabet.length);
  let out = '';
  while (out.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (byte < limit && out.length < length) out += alphabet[byte % alphabet.length];
    }
  }
  return out;
}

export function SecretEditor({
  project,
  existing,
  knownTags,
  onDone,
  onCancel,
}: {
  project: Project;
  existing?: DecryptedSecret;
  /** Tags already used in the project, offered as suggestions. */
  knownTags?: string[];
  onDone: () => void;
  onCancel: () => void;
}) {
  const { vault } = useUnlocked();
  const [label, setLabel] = useState(existing?.label ?? '');
  const [typeId, setTypeId] = useState(existing?.type ?? 'login');
  const [fields, setFields] = useState<Record<string, string>>(existing?.payload.fields ?? {});
  const [envText, setEnvText] = useState(
    existing?.type === 'env' ? formatDotenv(existing.payload.fields) : '',
  );
  const [rows, setRows] = useState<Row[]>(
    existing && existing.type !== 'env' && secretType(existing.type).freeform
      ? Object.entries(existing.payload.fields).map(([key, value]) => ({ key, value }))
      : [{ key: '', value: '' }],
  );
  const [tags, setTags] = useState<string[]>(existing?.payload.tags ?? []);
  const [tagDraft, setTagDraft] = useState('');
  const [rotateDays, setRotateDays] = useState(
    existing?.payload.rotateAfterDays ? String(existing.payload.rotateAfterDays) : '',
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const templates = useOrgTemplates(project.orgId);
  const type = secretType(typeId, templates);
  // A secret whose template was deleted keeps its type id; it is edited as free-form.
  const orphaned = templates !== undefined && typeId.startsWith('tpl:') && type.freeform;

  /** Everything besides the fields. Notes are kept as they are; the editor does not change them. */
  function extras(): Omit<SecretPayload, 'fields'> {
    const days = rotateDays.trim() ? Number(rotateDays) : undefined;
    if (days !== undefined && (!Number.isInteger(days) || days < 1 || days > 3650)) {
      throw new Error('Rotate every: enter a whole number of days from 1 to 3650.');
    }
    return {
      notes: existing?.payload.notes,
      // A tag typed but not confirmed with Enter is still meant to be saved.
      tags: normalizeTags([...tags, tagDraft]),
      rotateAfterDays: days,
    };
  }

  function buildPayload(): SecretPayload {
    if (typeId === 'env') return { fields: parseDotenv(envText), ...extras() };
    if (type.freeform) {
      const filled = rows.filter((row) => row.key.trim());
      const names = filled.map((row) => row.key.trim());
      const duplicate = names.find((name, index) => names.indexOf(name) !== index);
      // A repeated name would silently keep only the last value.
      if (duplicate) throw new Error(`The field "${duplicate}" appears twice.`);
      return {
        fields: Object.fromEntries(filled.map((row) => [row.key.trim(), row.value])),
        ...extras(),
      };
    }
    const known = Object.fromEntries(
      type.fields.filter((f) => fields[f.key]).map((f) => [f.key, fields[f.key]!]),
    );
    if (typeId === 'totp' && known.seed) parseTotp(known.seed);
    return { fields: known, ...extras() };
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload = buildPayload();
      if (existing) {
        const newLabel = label.trim() === existing.label ? undefined : label.trim();
        const newPayload = samePayload(existing.type, payload, existing.payload)
          ? undefined
          : payload;
        // Nothing changed: no request, and no empty new version.
        if (newLabel !== undefined || newPayload !== undefined) {
          await vault.updateSecret(
            project,
            existing,
            { label: newLabel, payload: newPayload },
            { templates },
          );
        }
      } else {
        await vault.createSecret(
          project,
          { label: label.trim(), type: typeId, payload },
          { templates },
        );
      }
      onDone();
    } catch (caught) {
      setError(errorMessage(caught));
      setBusy(false);
    }
  }

  return (
    <Panel className="p-4">
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-[1fr_160px]">
          <Field label="Label">
            <Input
              required
              autoFocus={!existing}
              maxLength={120}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </Field>
          <Field label="Type">
            <Select
              value={typeId}
              disabled={Boolean(existing)}
              onChange={(e) => setTypeId(e.target.value)}
            >
              {SECRET_TYPES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
              {templates && templates.length > 0 && (
                <optgroup label="Templates">
                  {templates.map(templateType).map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {orphaned && <option value={typeId}>Free-form (template deleted)</option>}
            </Select>
          </Field>
        </div>

        {typeId === 'env' && (
          <Field label="Variables" hint=".env format">
            <Textarea
              required
              placeholder={'DATABASE_URL=...\nAPI_KEY=...'}
              value={envText}
              onChange={(e) => setEnvText(e.target.value)}
            />
          </Field>
        )}

        {typeId !== 'env' && type.freeform && (
          <div className="space-y-2">
            <span className="block text-[12px] font-medium text-muted">Fields</span>
            {rows.map((row, index) => (
              <div key={index} className="flex gap-2">
                <Input
                  placeholder="name"
                  className="max-w-40"
                  value={row.key}
                  onChange={(e) =>
                    setRows(rows.map((r, i) => (i === index ? { ...r, key: e.target.value } : r)))
                  }
                />
                <Input
                  placeholder="value"
                  autoComplete="off"
                  value={row.value}
                  onChange={(e) =>
                    setRows(rows.map((r, i) => (i === index ? { ...r, value: e.target.value } : r)))
                  }
                />
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => setRows(rows.filter((_, i) => i !== index))}
                >
                  Remove
                </Button>
              </div>
            ))}
            <Button
              type="button"
              variant="ghost"
              onClick={() => setRows([...rows, { key: '', value: '' }])}
            >
              Add field
            </Button>
          </div>
        )}

        {!type.freeform &&
          type.fields.map((field) => (
            <Field
              key={field.key}
              label={field.label}
              hint={field.required ? undefined : 'optional'}
            >
              {field.multiline ? (
                <>
                  <Textarea
                    required={field.required}
                    placeholder={
                      field.key === 'private_key'
                        ? '-----BEGIN OPENSSH PRIVATE KEY-----'
                        : field.key === 'public_key'
                          ? 'ssh-ed25519 AAAA... comment'
                          : undefined
                    }
                    value={fields[field.key] ?? ''}
                    onChange={(e) => setFields({ ...fields, [field.key]: e.target.value })}
                  />
                  {typeId === 'ssh_key' &&
                    (field.key === 'private_key' || field.key === 'public_key') && (
                      <SshKeyHint
                        field={field.key}
                        value={fields[field.key] ?? ''}
                        publicKeyMissing={!fields.public_key?.trim()}
                        onUsePublic={(publicKey) => setFields({ ...fields, public_key: publicKey })}
                      />
                    )}
                </>
              ) : (
                <div className="flex gap-2">
                  <Input
                    type={field.sensitive ? 'password' : 'text'}
                    autoComplete={field.sensitive ? 'new-password' : 'off'}
                    required={field.required}
                    value={fields[field.key] ?? ''}
                    onChange={(e) => setFields({ ...fields, [field.key]: e.target.value })}
                  />
                  {field.key === 'password' && (
                    <Button
                      type="button"
                      onClick={() => setFields({ ...fields, password: randomPassword() })}
                    >
                      Generate
                    </Button>
                  )}
                </div>
              )}
            </Field>
          ))}

        <div className="grid gap-4 sm:grid-cols-[1fr_160px]">
          <div>
            <span className="mb-1.5 flex items-baseline justify-between text-[12px] font-medium text-muted">
              Tags
              <span className="font-normal text-faint">encrypted, optional</span>
            </span>
            <TagInput
              tags={tags}
              onChange={setTags}
              draft={tagDraft}
              onDraftChange={setTagDraft}
              suggestions={knownTags}
            />
          </div>
          <Field label="Rotate every" hint="days">
            <Input
              type="number"
              min={1}
              max={3650}
              step={1}
              placeholder="never"
              value={rotateDays}
              onChange={(e) => setRotateDays(e.target.value)}
            />
          </Field>
        </div>

        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={busy}>
            {existing ? 'Save new version' : 'Add secret'}
          </Button>
        </div>
      </form>
    </Panel>
  );
}
