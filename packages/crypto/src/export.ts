import { decrypt, DecryptionError, encrypt } from './aead';
import { fromBase64Url, randomBytes, toBase64Url, wipe } from './bytes';
import {
  assertKdfParams,
  DEFAULT_KDF_PARAMS,
  deriveMasterKey,
  deriveSubkey,
  KDF_SALT_LENGTH,
  type KdfParams,
} from './kdf';

/**
 * Password-protected export files. The password goes through Argon2id with a fresh random
 * salt; the derived key seals the export with XChaCha20-Poly1305. Nothing here depends on
 * the account, so a file can be opened on any device by whoever knows its password.
 */

export const EXPORT_FORMAT = 'crypwt-export-encrypted';
const CONTEXT = 'crypwt/export/v1';

export interface EncryptedExport {
  format: typeof EXPORT_FORMAT;
  version: 1;
  kdf: KdfParams & { salt: string };
  ciphertext: string;
}

export class ExportPasswordError extends Error {
  constructor() {
    super('wrong export password, or the file was changed');
    this.name = 'ExportPasswordError';
  }
}

async function exportKey(password: string, salt: Uint8Array, params: KdfParams) {
  const master = await deriveMasterKey(password, salt, params);
  const key = deriveSubkey(master, CONTEXT);
  wipe(master);
  return key;
}

export async function encryptExport(
  password: string,
  bytes: Uint8Array,
  params: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<EncryptedExport> {
  if (!password) throw new Error('an export password is required');
  const salt = randomBytes(KDF_SALT_LENGTH);
  const key = await exportKey(password, salt, params);
  try {
    return {
      format: EXPORT_FORMAT,
      version: 1,
      kdf: { ...params, salt: toBase64Url(salt) },
      ciphertext: encrypt(key, bytes, CONTEXT),
    };
  } finally {
    wipe(key);
  }
}

/** Whether parsed JSON looks like an encrypted export, before asking for its password. */
export function isEncryptedExport(value: unknown): value is EncryptedExport {
  return (
    typeof value === 'object' &&
    value !== null &&
    (value as { format?: unknown }).format === EXPORT_FORMAT
  );
}

export async function decryptExport(password: string, envelope: unknown): Promise<Uint8Array> {
  if (!isEncryptedExport(envelope)) throw new Error('not an encrypted crypwt export');
  if (envelope.version !== 1) {
    throw new Error(`unsupported export version ${String(envelope.version)}`);
  }
  const kdf: Partial<EncryptedExport['kdf']> = envelope.kdf ?? {};
  const params = {
    algorithm: kdf.algorithm,
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
  } as KdfParams;
  // A crafted file must not be able to make this burn unbounded memory or time.
  assertKdfParams(params);
  let salt: Uint8Array;
  try {
    salt = fromBase64Url(String(kdf.salt));
  } catch {
    throw new Error('the export file is damaged');
  }
  const key = await exportKey(password, salt, params);
  try {
    return decrypt(key, String(envelope.ciphertext), CONTEXT);
  } catch (error) {
    if (error instanceof DecryptionError) throw new ExportPasswordError();
    throw error;
  } finally {
    wipe(key);
  }
}
