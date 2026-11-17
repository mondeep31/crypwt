import { decryptShare, encryptShare, newShareKey } from '@crypwt/crypto';
import { z } from 'zod';
import type { ApiClient } from './api-client';
import { labelSchema, secretTypeSchema } from './schemas';
import { secretPayloadSchema } from './secret-types';

/** What a one-time link carries: a snapshot of one secret version. */
export const sharedSecretSchema = z.object({
  label: labelSchema,
  type: secretTypeSchema,
  payload: secretPayloadSchema,
});
export type SharedSecret = z.infer<typeof sharedSecretSchema>;

/** Encrypts a snapshot for a new link. Returns the link id, its key and the ciphertext. */
export function sealShare(content: SharedSecret) {
  const id = crypto.randomUUID();
  const key = newShareKey();
  return { id, key, ciphertext: encryptShare(key, id, sharedSecretSchema.parse(content)) };
}

/** Splits a link into its id and key. Accepts a full URL or just `<id>#<key>`. */
export function parseShareLink(link: string): { id: string; key: string } {
  const [path = '', key = ''] = link.trim().split('#');
  const id = path.split('/').filter(Boolean).pop() ?? '';
  if (!z.uuid().safeParse(id).success || !key) {
    throw new Error('that is not a complete share link');
  }
  return { id, key };
}

/** Opens a link: the server hands over the ciphertext once and deletes it. */
export async function openShare(api: ApiClient, id: string, key: string): Promise<SharedSecret> {
  const { ciphertext } = await api.shares.open(id);
  return sharedSecretSchema.parse(decryptShare(key, id, ciphertext));
}
