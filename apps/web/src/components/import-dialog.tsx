'use client';

import { ExportPasswordError } from '@crypwt/crypto';
import {
  detectFormat,
  IMPORT_FORMATS,
  IMPORT_FORMAT_NAMES,
  isEncryptedExportText,
  parseImport,
  prepareItems,
  type ImportFormat,
  type ImportItem,
  type ImportResult,
  type Project,
} from '@crypwt/shared';
import { useState, type FormEvent } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { Modal } from './dialog';
import { PlusIcon } from './icons';
import { Button, ErrorText, Field, Input, Muted, Select } from './ui';

const PREVIEW_ROWS = 50;

type Step =
  | { name: 'pick' }
  | { name: 'preview'; items: ImportItem[] }
  | { name: 'importing'; done: number; total: number }
  | { name: 'done'; result: ImportResult };

/**
 * Imports another manager's export into a project. The file is read, parsed and (for a
 * crypwt export) decrypted in this browser; secrets are encrypted here before upload.
 */
export function ImportButton({
  project,
  onImported,
}: {
  project: Project;
  onImported: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <PlusIcon width={14} height={14} />
        Import
      </Button>
      {/* Mounted only while open, so closing forgets the file and its contents. */}
      {open && (
        <ImportDialog project={project} onClose={() => setOpen(false)} onImported={onImported} />
      )}
    </>
  );
}

function ImportDialog({
  project,
  onClose,
  onImported,
}: {
  project: Project;
  onClose: () => void;
  onImported: () => void;
}) {
  const { vault } = useUnlocked();
  const [format, setFormat] = useState<ImportFormat | 'auto'>('auto');
  const [file, setFile] = useState<{ name: string; text: string }>();
  const [password, setPassword] = useState('');
  const [step, setStep] = useState<Step>({ name: 'pick' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const detected = file ? detectFormat(file.name, file.text) : null;
  const chosen = format === 'auto' ? detected : format;
  const needsPassword = chosen === 'crypwt' && !!file && isEncryptedExportText(file.text);

  async function choose(selected: File | undefined) {
    setError('');
    setFile(undefined);
    if (!selected) return;
    try {
      setFile({ name: selected.name, text: await selected.text() });
    } catch {
      setError(`Could not read ${selected.name}.`);
    }
  }

  async function read(event: FormEvent) {
    event.preventDefault();
    if (!file || !chosen) return;
    setError('');
    setBusy(true);
    try {
      const items = await parseImport(chosen, file.text, needsPassword ? password : undefined);
      if (items.length === 0) throw new Error('The file holds nothing to import.');
      const { secrets } = await vault.api.secrets.list(project.id);
      setStep({
        name: 'preview',
        items: prepareItems(
          items,
          secrets.map((s) => s.label),
        ),
      });
    } catch (caught) {
      setError(
        caught instanceof ExportPasswordError
          ? 'Wrong export password, or the file was changed.'
          : errorMessage(caught),
      );
    } finally {
      setBusy(false);
    }
  }

  async function run(items: ImportItem[]) {
    setError('');
    setStep({ name: 'importing', done: 0, total: items.length });
    try {
      const result = await vault.importItems(project, items, (done, total) =>
        setStep({ name: 'importing', done, total }),
      );
      setStep({ name: 'done', result });
      onImported();
    } catch (caught) {
      setError(errorMessage(caught));
      setStep({ name: 'preview', items });
    }
  }

  // An import in flight cannot be cancelled halfway, so the dialog stays until it ends.
  const close = () => {
    if (step.name !== 'importing') onClose();
  };

  return (
    <Modal
      open
      onClose={close}
      title={`Import into ${project.name}`}
      description="The file is read and encrypted in this browser. Nothing leaves it unencrypted."
      width="max-w-2xl"
    >
      {step.name === 'pick' && (
        <form onSubmit={read} className="space-y-4">
          <Field label="Format">
            <Select value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>
              <option value="auto">
                Detect automatically
                {detected ? ` (${IMPORT_FORMAT_NAMES[detected]})` : ''}
              </option>
              {IMPORT_FORMATS.map((id) => (
                <option key={id} value={id}>
                  {IMPORT_FORMAT_NAMES[id]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="File" hint=".json, .csv or .cwtx">
            <input
              type="file"
              accept=".json,.csv,.cwtx,application/json,text/csv"
              onChange={(e) => void choose(e.target.files?.[0])}
              className="block w-full text-[13px] text-muted file:mr-3 file:h-9 file:cursor-pointer file:rounded-md file:border file:border-line-strong file:bg-raised file:px-3.5 file:text-[13px] file:font-semibold file:text-fg"
            />
          </Field>
          {file && !chosen && (
            <ErrorText>Could not tell the format of {file.name}. Choose it above.</ErrorText>
          )}
          {needsPassword && (
            <Field label="Export password">
              <Input
                type="password"
                autoFocus
                autoComplete="off"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
          )}
          {chosen === 'bitwarden' || chosen === 'lastpass' || chosen === '1password' ? (
            <Muted>
              Exports from other managers hold every password in plain text. Delete the file once
              the import is done.
            </Muted>
          ) : null}
          <ErrorText>{error}</ErrorText>
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              busy={busy}
              disabled={!file || !chosen || (needsPassword && !password)}
            >
              Preview
            </Button>
          </div>
        </form>
      )}

      {step.name === 'preview' && (
        <div className="space-y-4">
          <Muted>
            {step.items.length} secret(s) will be created
            {step.items.length > PREVIEW_ROWS ? `; the first ${PREVIEW_ROWS} are shown` : ''}.
            Labels already in the project get a number added.
          </Muted>
          <div className="max-h-80 overflow-auto rounded-md border border-line">
            <table className="w-full text-left text-[13px]">
              <thead className="sticky top-0 bg-raised text-[12px] text-muted">
                <tr>
                  <th className="px-3 py-2 font-medium">Label</th>
                  <th className="px-3 py-2 font-medium">Type</th>
                  <th className="px-3 py-2 font-medium">Tags</th>
                </tr>
              </thead>
              <tbody>
                {step.items.slice(0, PREVIEW_ROWS).map((item, index) => (
                  <tr key={index} className="border-t border-line">
                    <td className="max-w-64 truncate px-3 py-1.5">
                      {item.label}
                      {item.attachments?.length ? (
                        <span className="ml-2 text-faint">+{item.attachments.length} file(s)</span>
                      ) : null}
                    </td>
                    <td className="px-3 py-1.5 text-muted">{item.type}</td>
                    <td className="truncate px-3 py-1.5 text-muted">
                      {(item.payload.tags ?? []).join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ErrorText>{error}</ErrorText>
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={() => setStep({ name: 'pick' })}>
              Back
            </Button>
            <Button variant="primary" onClick={() => void run(step.items)}>
              Import {step.items.length}
            </Button>
          </div>
        </div>
      )}

      {step.name === 'importing' && (
        <div className="space-y-2" aria-live="polite">
          <div
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={step.total}
            aria-valuenow={step.done}
            className="h-2 overflow-hidden rounded-full bg-raised"
          >
            <div
              className="h-full bg-accent transition-[width]"
              style={{ width: `${step.total ? (step.done / step.total) * 100 : 0}%` }}
            />
          </div>
          <Muted>
            Encrypting and saving {step.done} of {step.total}
          </Muted>
        </div>
      )}

      {step.name === 'done' && (
        <div className="space-y-4">
          <p className="text-[13px]">
            Imported {step.result.created} secret(s) into {project.name}.
          </p>
          {step.result.skipped.length > 0 && (
            <div className="space-y-2">
              <p className="text-[13px] font-semibold text-warn">
                {step.result.skipped.length} problem(s)
              </p>
              <ul className="max-h-60 space-y-1 overflow-auto text-[13px]">
                {step.result.skipped.map((skip, index) => (
                  <li key={index}>
                    <span className="font-medium">{skip.label}</span>
                    <span className="text-muted">: {skip.reason}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="flex justify-end">
            <Button variant="primary" onClick={onClose}>
              Done
            </Button>
          </div>
        </div>
      )}
    </Modal>
  );
}
