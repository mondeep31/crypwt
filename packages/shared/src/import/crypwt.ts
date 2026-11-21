import {
  decryptExport,
  encryptExport,
  fromBase64Url,
  isEncryptedExport,
  toBase64Url,
  utf8Decode,
  utf8Encode,
  type EncryptedExport,
  type KdfParams,
} from '@crypwt/crypto';
import { z } from 'zod';
import { secretPayloadSchema } from '../secret-types';
import { ImportError, type ImportItem } from './common';

export const EXPORT_FILE_EXTENSION = '.cwtx';

/** Standard base64 (with padding), as written into export files. */
export function toBase64(bytes: Uint8Array): string {
  const url = toBase64Url(bytes).replace(/-/g, '+').replace(/_/g, '/');
  return url + '='.repeat((4 - (url.length % 4)) % 4);
}

export function fromBase64(text: string): Uint8Array {
  return fromBase64Url(text.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'));
}

const exportAttachmentSchema = z.object({
  name: z.string(),
  type: z.string(),
  data: z.string(),
});

const exportSecretSchema = z.object({
  label: z.string(),
  type: z.string(),
  payload: secretPayloadSchema,
  attachments: z.array(exportAttachmentSchema).default([]),
});

export const exportDataSchema = z.object({
  format: z.literal('crypwt-export'),
  version: z.literal(1),
  exportedAt: z.string(),
  projects: z.array(
    z.object({
      name: z.string(),
      description: z.string().default(''),
      secrets: z.array(exportSecretSchema),
    }),
  ),
});

/** The decrypted content of a .cwtx file. */
export type ExportData = z.input<typeof exportDataSchema>;

/** Whether the file needs a password before it can be read. */
export function isEncryptedExportText(text: string): boolean {
  try {
    return isEncryptedExport(JSON.parse(text));
  } catch {
    return false;
  }
}

export async function sealExport(
  data: ExportData,
  password: string,
  params?: KdfParams,
): Promise<EncryptedExport> {
  return encryptExport(password, utf8Encode(JSON.stringify(data)), params);
}

/**
 * Reads a crypwt export file: decrypts it with `password` if it is encrypted, then checks
 * its shape. Throws ExportPasswordError for a wrong password.
 */
export async function openExport(text: string, password?: string): Promise<ExportData> {
  let json: unknown;
  try {
    json = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    throw new ImportError('not a crypwt export (the file is not valid JSON)');
  }
  if (isEncryptedExport(json)) {
    if (!password) throw new ImportError('this export is encrypted; its password is needed');
    json = JSON.parse(utf8Decode(await decryptExport(password, json)));
  }
  const parsed = exportDataSchema.safeParse(json);
  if (!parsed.success) throw new ImportError('not a crypwt export, or from a newer version');
  return parsed.data;
}

/** Every secret of every project in the export, with its attachments decoded. */
export function exportItems(data: ExportData): ImportItem[] {
  const parsed = exportDataSchema.parse(data);
  return parsed.projects.flatMap((project) =>
    project.secrets.map((secret) => ({
      label: secret.label,
      type: secret.type,
      payload: secret.payload,
      project: project.name,
      ...(secret.attachments.length > 0
        ? {
            attachments: secret.attachments.map((a) => ({
              name: a.name,
              type: a.type,
              bytes: fromBase64(a.data),
            })),
          }
        : {}),
    })),
  );
}
