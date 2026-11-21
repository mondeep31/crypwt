'use client';

import {
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS_PER_SECRET,
  type DecryptedAttachment,
  type Project,
} from '@crypwt/shared';
import { useCallback, useEffect, useRef, useState } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { useConfirm } from './dialog';
import { PaperclipIcon, PlusIcon } from './icons';
import { Button, ErrorText, Muted } from './ui';

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/**
 * Files attached to a secret. Everything is encrypted and decrypted in this browser; the
 * server only stores ciphertext, so names and contents never reach it in the clear.
 */
export function Attachments({
  project,
  secretId,
  canWrite,
  onChanged,
}: {
  project: Project;
  secretId: string;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { vault } = useUnlocked();
  const confirm = useConfirm();
  const input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<DecryptedAttachment[]>();
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState('');

  const load = useCallback(() => {
    vault.listAttachments(project, secretId).then(setFiles, (e) => setError(errorMessage(e)));
  }, [vault, project, secretId]);
  useEffect(load, [load]);

  async function add(file: File) {
    setError('');
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setError(
        `${file.name} is ${formatBytes(file.size)}. Files can be at most ${formatBytes(MAX_ATTACHMENT_BYTES)}.`,
      );
      return;
    }
    setBusy('add');
    try {
      await vault.addAttachment(project, secretId, {
        name: file.name,
        type: file.type,
        bytes: new Uint8Array(await file.arrayBuffer()),
      });
      load();
      onChanged();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(undefined);
    }
  }

  async function download(attachment: DecryptedAttachment) {
    setError('');
    setBusy(attachment.id);
    try {
      const file = await vault.readAttachment(project, secretId, attachment.id);
      const blob = new Blob([file.bytes.slice()], {
        type: file.type || 'application/octet-stream',
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = file.name;
      document.body.appendChild(link);
      link.click();
      link.remove();
      // Give the browser a moment to start the download before the decrypted copy is released.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(undefined);
    }
  }

  async function remove(attachment: DecryptedAttachment) {
    const ok = await confirm({
      title: `Delete ${attachment.name}?`,
      body: 'The file is deleted for all members.',
      confirmLabel: 'Delete file',
      danger: true,
    });
    if (!ok) return;
    setError('');
    try {
      await vault.removeAttachment(project, secretId, attachment.id);
      load();
      onChanged();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  if (!files && !error) return <Muted>Decrypting attachments</Muted>;
  if (files && files.length === 0 && !canWrite) return null;
  const full = (files?.length ?? 0) >= MAX_ATTACHMENTS_PER_SECRET;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <h4 className="text-[12px] font-medium text-muted">Attachments</h4>
        {canWrite && (
          <>
            <input
              ref={input}
              type="file"
              className="hidden"
              aria-label="Add file"
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                if (file) void add(file);
              }}
            />
            <Button
              variant="ghost"
              busy={busy === 'add'}
              disabled={full}
              title={full ? `At most ${MAX_ATTACHMENTS_PER_SECRET} files per secret` : undefined}
              onClick={() => input.current?.click()}
            >
              <PlusIcon />
              Add file
            </Button>
          </>
        )}
      </div>
      {files && files.length === 0 && (
        <p className="text-[12px] text-faint">
          No files. Up to {formatBytes(MAX_ATTACHMENT_BYTES)} each, encrypted before upload.
        </p>
      )}
      {files && files.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line">
          {files.map((file) => (
            <li key={file.id} className="flex items-center gap-3 px-3 py-2 text-[13px]">
              <PaperclipIcon className="shrink-0 text-faint" />
              <span className="min-w-0 flex-1 truncate font-medium" title={file.name}>
                {file.name}
              </span>
              <span className="shrink-0 text-faint">{formatBytes(file.size)}</span>
              <span
                className="hidden shrink-0 text-faint sm:inline"
                title={file.createdByEmail ? `Added by ${file.createdByEmail}` : undefined}
              >
                {new Date(file.createdAt).toLocaleDateString()}
              </span>
              <Button variant="ghost" busy={busy === file.id} onClick={() => void download(file)}>
                Download
              </Button>
              {canWrite && (
                <Button
                  variant="ghost"
                  className="hover:text-danger"
                  onClick={() => void remove(file)}
                >
                  Delete
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <ErrorText>{error}</ErrorText>
    </div>
  );
}
