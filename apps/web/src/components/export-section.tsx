'use client';

import { EXPORT_FILE_EXTENSION, sealExport, type Project } from '@crypwt/shared';
import { useState, type FormEvent } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { Button, ErrorText, Field, Input, Muted, Panel, Section } from './ui';

/** Shorter export passwords are refused: the file is only as strong as this password. */
const MIN_PASSWORD = 10;

/** A file name without characters that file systems refuse. */
function fileName(project: Project): string {
  // eslint-disable-next-line no-control-regex
  const base = project.name.replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '-').trim() || 'export';
  return `${base}${EXPORT_FILE_EXTENSION}`;
}

/**
 * Downloads the project, attachments included, as a password-encrypted .cwtx file. The
 * secrets are decrypted and re-encrypted under the export password in this browser.
 */
export function ExportSection({ project }: { project: Project }) {
  const { vault } = useUnlocked();
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  async function download(event: FormEvent) {
    event.preventDefault();
    setError('');
    setDone(false);
    if (password.length < MIN_PASSWORD) {
      setError(`Use an export password of at least ${MIN_PASSWORD} characters.`);
      return;
    }
    if (password !== repeat) {
      setError('The passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const data = await vault.exportProjects([project]);
      const sealed = await sealExport(data, password);
      const blob = new Blob([JSON.stringify(sealed)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = fileName(project);
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setPassword('');
      setRepeat('');
      setDone(true);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title="Export"
      description="A backup of every secret and file in this project, encrypted with a password you choose."
    >
      <Panel className="p-4">
        <form onSubmit={download} className="space-y-4">
          <Muted>
            Anyone with the file and its password can read everything in it, so pick a long, unique
            password and keep it apart from the file. Import it later into any project with Import.
          </Muted>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Export password">
              <Input
                type="password"
                autoComplete="new-password"
                minLength={MIN_PASSWORD}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
            <Field label="Repeat password">
              <Input
                type="password"
                autoComplete="new-password"
                value={repeat}
                onChange={(e) => setRepeat(e.target.value)}
              />
            </Field>
          </div>
          <ErrorText>{error}</ErrorText>
          <div className="flex items-center justify-end gap-3">
            {done && <span className="text-[12px] text-ok">Downloaded {fileName(project)}</span>}
            <Button type="submit" variant="primary" busy={busy} disabled={!password || !repeat}>
              Download export
            </Button>
          </div>
        </form>
      </Panel>
    </Section>
  );
}
