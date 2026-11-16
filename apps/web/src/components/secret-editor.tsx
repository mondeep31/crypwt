'use client';

import { parseTotp } from '@crypwt/crypto';
import {
  formatDotenv,
  parseDotenv,
  SECRET_TYPES,
  secretType,
  type DecryptedSecret,
  type Project,
  type SecretPayload,
} from '@crypwt/shared';
import { useState, type FormEvent } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { Button, ErrorText, Field, Input, Panel, Select, Textarea } from './ui';

interface Row {
  key: string;
  value: string;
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
  onDone,
  onCancel,
}: {
  project: Project;
  existing?: DecryptedSecret;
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const type = secretType(typeId);

  function buildPayload(): SecretPayload {
    if (typeId === 'env') return { fields: parseDotenv(envText), notes: existing?.payload.notes };
    if (type.freeform) {
      const filled = rows.filter((row) => row.key.trim());
      return {
        fields: Object.fromEntries(filled.map((row) => [row.key.trim(), row.value])),
        notes: existing?.payload.notes,
      };
    }
    const known = Object.fromEntries(
      type.fields.filter((f) => fields[f.key]).map((f) => [f.key, fields[f.key]!]),
    );
    if (typeId === 'totp' && known.seed) parseTotp(known.seed);
    return { fields: known, notes: existing?.payload.notes };
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload = buildPayload();
      if (existing) {
        await vault.updateSecret(project, existing, {
          label: label.trim() === existing.label ? undefined : label.trim(),
          payload,
        });
      } else {
        await vault.createSecret(project, { label: label.trim(), type: typeId, payload });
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
                <Textarea
                  required={field.required}
                  value={fields[field.key] ?? ''}
                  onChange={(e) => setFields({ ...fields, [field.key]: e.target.value })}
                />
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
