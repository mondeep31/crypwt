import {
  decryptShare,
  decryptShareV2,
  deriveShareKeysV2,
  encryptShare,
  encryptShareV2,
  MIN_SHARE_PASSCODE,
  newShareKey,
  shareVerifierHash,
} from '@crypwt/crypto';
import { z } from 'zod';
import type { ApiClient } from './api-client';
import { labelSchema, MAX_SHARE_ITEMS, secretTypeSchema } from './schemas';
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

/** What a passcode-protected link carries: one or more secrets, or chosen env keys of them. */
export const sharedBundleSchema = z.object({
  v: z.literal(2),
  project: z.string().max(200),
  items: z.array(sharedSecretSchema).min(1).max(MAX_SHARE_ITEMS),
});
export type SharedBundle = z.infer<typeof sharedBundleSchema>;

export function checkSharePasscode(passcode: string): void {
  if (passcode.length < MIN_SHARE_PASSCODE) {
    throw new Error(`the passcode needs at least ${MIN_SHARE_PASSCODE} characters`);
  }
}

/** Encrypts a bundle for a new passcode-protected link. */
export async function sealBundle(content: SharedBundle, passcode: string) {
  checkSharePasscode(passcode);
  const id = crypto.randomUUID();
  const key = newShareKey();
  const keys = await deriveShareKeysV2(key, passcode);
  return {
    id,
    key,
    verifierHash: shareVerifierHash(keys.verifier),
    ciphertext: encryptShareV2(keys, id, sharedBundleSchema.parse(content)),
  };
}

/** Works out the verifier to send when opening a passcode-protected link. */
export async function shareOpenKeys(key: string, passcode: string) {
  return deriveShareKeysV2(key, passcode);
}

/** Decrypts what the server handed over for a passcode-protected link. */
export function decryptBundle(
  keys: Awaited<ReturnType<typeof deriveShareKeysV2>>,
  id: string,
  ciphertext: string,
): SharedBundle {
  return sharedBundleSchema.parse(decryptShareV2(keys, id, ciphertext));
}

/** Opens a passcode-protected link. A wrong passcode is refused by the server, and counted. */
export async function openBundle(
  api: ApiClient,
  id: string,
  key: string,
  passcode: string,
): Promise<SharedBundle> {
  const keys = await deriveShareKeysV2(key, passcode);
  const { ciphertext } = await api.shares.open(id, keys.verifier);
  return decryptBundle(keys, id, ciphertext);
}
