'use client';

import { orgTemplateSchema, TEMPLATE_PREFIX, type OrgTemplate } from '@crypwt/shared';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Modal, useConfirm } from '@/components/dialog';
import { PlusIcon } from '@/components/icons';
import { Badge, Button, ErrorText, Field, Input, Muted, Panel, Section } from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

/** The org's secret templates: undefined while loading, empty if they cannot be read. */
export function useOrgTemplates(orgId: string): OrgTemplate[] | undefined {
  const [templates, setTemplates] = useState<OrgTemplate[]>();
  useEffect(() => {
    let cancelled = false;
    api.orgs.templates(orgId).then(
      (r) => !cancelled && setTemplates(r.templates),
      // Without them, template secrets show as free-form, which is still correct.
      () => !cancelled && setTemplates([]),
    );
    return () => {
      cancelled = true;
    };
  }, [orgId]);
  return templates;
}

/** "Database (prod)" -> "database-prod": the id secrets of this template carry. */
export function slugify(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
    .replace(/-+$/, '');
}

type FieldRow = OrgTemplate['fields'][number];
const emptyField = (): FieldRow => ({
  key: '',
  label: '',
  sensitive: true,
  multiline: false,
  required: false,
});

function TemplateDialog({
  open,
  initial,
  takenIds,
  onSave,
  onClose,
}: {
  open: boolean;
  initial?: OrgTemplate;
  takenIds: string[];
  onSave: (template: OrgTemplate) => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? '');
  const [id, setId] = useState(initial?.id ?? '');
  const [idEdited, setIdEdited] = useState(Boolean(initial));
  const [fields, setFields] = useState<FieldRow[]>(initial?.fields ?? [emptyField()]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const setField = (index: number, patch: Partial<FieldRow>) =>
    setFields(fields.map((f, i) => (i === index ? { ...f, ...patch } : f)));

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    const candidate = {
      id: id.trim(),
      name: name.trim(),
      fields: fields
        .filter((f) => f.key.trim() || f.label.trim())
        .map((f) => ({
          ...f,
          key: f.key.trim(),
          // A field without a label shows its key.
          label: f.label.trim() || f.key.trim(),
        })),
    };
    const parsed = orgTemplateSchema.safeParse(candidate);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const where = issue?.path[0] === 'fields' ? 'Fields' : issue?.path[0] === 'id' ? 'Id' : '';
      setError(`${where ? `${where}: ` : ''}${issue?.message ?? 'invalid template'}`);
      return;
    }
    if (takenIds.includes(parsed.data.id)) {
      setError(`Another template already uses the id "${parsed.data.id}".`);
      return;
    }
    setBusy(true);
    try {
      await onSave(parsed.data);
      onClose();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title={initial ? `Edit ${initial.name}` : 'New template'}
      description="Members pick it as a type when they add a secret. Only the values are encrypted: the server sees the template's name and field names."
    >
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name">
            <Input
              required
              autoFocus
              maxLength={80}
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (!idEdited) setId(slugify(e.target.value));
              }}
            />
          </Field>
          <Field label="Id" hint={initial ? 'fixed: secrets refer to it' : `${TEMPLATE_PREFIX}…`}>
            <Input
              required
              maxLength={40}
              disabled={Boolean(initial)}
              className="font-mono text-[12px]"
              value={id}
              onChange={(e) => {
                setIdEdited(true);
                setId(e.target.value);
              }}
            />
          </Field>
        </div>

        <fieldset className="space-y-2">
          <legend className="mb-1.5 text-[12px] font-medium text-muted">Fields</legend>
          {fields.map((field, index) => (
            <div
              key={index}
              className="space-y-2 rounded-md border border-line p-2 sm:flex sm:items-center sm:gap-2 sm:space-y-0"
            >
              <Input
                aria-label="Field key"
                placeholder="key"
                className="font-mono text-[12px] sm:max-w-36"
                maxLength={60}
                value={field.key}
                onChange={(e) => setField(index, { key: e.target.value })}
              />
              <Input
                aria-label="Field label"
                placeholder="Label"
                maxLength={80}
                value={field.label}
                onChange={(e) => setField(index, { label: e.target.value })}
              />
              <div className="flex shrink-0 flex-wrap items-center gap-3 text-[12px]">
                {(['sensitive', 'multiline', 'required'] as const).map((flag) => (
                  <label key={flag} className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={Boolean(field[flag])}
                      onChange={(e) => setField(index, { [flag]: e.target.checked })}
                    />
                    {flag}
                  </label>
                ))}
                <Button
                  type="button"
                  variant="ghost"
                  className="hover:text-danger"
                  disabled={fields.length === 1}
                  onClick={() => setFields(fields.filter((_, i) => i !== index))}
                >
                  Remove
                </Button>
              </div>
            </div>
          ))}
          <Button
            type="button"
            variant="ghost"
            disabled={fields.length >= 30}
            onClick={() => setFields([...fields, emptyField()])}
          >
            Add field
          </Button>
        </fieldset>

        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={busy}>
            {initial ? 'Save template' : 'Add template'}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

/** Org settings: owners define secret templates, members see them. */
export function OrgTemplatesSection({ orgId, canEdit }: { orgId: string; canEdit: boolean }) {
  const confirm = useConfirm();
  const [templates, setTemplates] = useState<OrgTemplate[]>();
  // undefined: closed; null: a new template; otherwise the one being edited.
  const [editing, setEditing] = useState<OrgTemplate | null>();
  const [error, setError] = useState('');

  const load = useCallback(
    () =>
      api.orgs.templates(orgId).then(
        (r) => setTemplates(r.templates),
        (e) => setError(errorMessage(e)),
      ),
    [orgId],
  );
  useEffect(() => void load(), [load]);

  async function save(next: OrgTemplate[]) {
    const saved = await api.orgs.setTemplates(orgId, next);
    setTemplates(saved.templates);
  }

  async function remove(template: OrgTemplate) {
    const ok = await confirm({
      title: `Delete ${template.name}?`,
      body: 'Secrets made from it keep their values and show as free-form fields.',
      confirmLabel: 'Delete template',
      danger: true,
    });
    if (!ok || !templates) return;
    setError('');
    try {
      await save(templates.filter((t) => t.id !== template.id));
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  const list = templates ?? [];
  return (
    <Section
      title="Secret templates"
      description="Your own secret types with fixed fields, offered after the built-in types."
      action={
        canEdit && (
          <Button onClick={() => setEditing(null)} disabled={!templates}>
            <PlusIcon />
            New template
          </Button>
        )
      }
    >
      {templates && list.length === 0 && (
        <Muted>
          No templates yet.{canEdit ? '' : ' Organization owners can add them.'} Template and field
          names are visible to the server; the values stay encrypted.
        </Muted>
      )}
      {list.length > 0 && (
        <Panel className="divide-y divide-line">
          {list.map((template) => (
            <div
              key={template.id}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <div className="min-w-0 space-y-1">
                <p className="font-semibold">
                  {template.name}{' '}
                  <span className="font-mono text-[11px] font-normal text-faint">
                    {TEMPLATE_PREFIX}
                    {template.id}
                  </span>
                </p>
                <div className="flex flex-wrap gap-1">
                  {template.fields.map((f) => (
                    <Badge key={f.key} title={f.sensitive ? 'sensitive' : undefined}>
                      {f.label}
                      {f.required ? ' *' : ''}
                    </Badge>
                  ))}
                </div>
              </div>
              {canEdit && (
                <div className="flex items-center gap-3">
                  <Button variant="ghost" onClick={() => setEditing(template)}>
                    Edit
                  </Button>
                  <Button
                    variant="ghost"
                    className="hover:text-danger"
                    onClick={() => void remove(template)}
                  >
                    Delete
                  </Button>
                </div>
              )}
            </div>
          ))}
        </Panel>
      )}
      <ErrorText>{error}</ErrorText>
      {editing !== undefined && (
        <TemplateDialog
          open
          initial={editing ?? undefined}
          takenIds={list.filter((t) => t.id !== editing?.id).map((t) => t.id)}
          onClose={() => setEditing(undefined)}
          onSave={(template) =>
            save(
              editing ? list.map((t) => (t.id === editing.id ? template : t)) : [...list, template],
            )
          }
        />
      )}
    </Section>
  );
}
