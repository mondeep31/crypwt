import { decrypt, DecryptionError, encrypt, KEY_LENGTH } from './aead';
import {
  base32Decode,
  base32Encode,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  utf8Decode,
  utf8Encode,
  wipe,
} from './bytes';
import {
  DEFAULT_KDF_PARAMS,
  deriveMasterKey,
  deriveSubkey,
  KDF_SALT_LENGTH,
  type KdfParams,
} from './kdf';
import { generateKeyPair, seal, unseal } from './sealed';

const CONTEXT = {
  accountKey: 'crypwt/account-key/v1',
  recoveryAccountKey: 'crypwt/account-key/recovery/v1',
  privateKey: 'crypwt/private-key/v1',
  projectKey: (projectId: string, keyVersion: number) =>
    `crypwt/project-key/v1|${projectId}|${keyVersion}`,
  secret: (projectId: string, secretId: string, version: number) =>
    `crypwt/secret/v1|${projectId}|${secretId}|${version}`,
  attachmentKey: (projectId: string, attachmentId: string, keyVersion: number) =>
    `crypwt/attachment-key/v1|${projectId}|${attachmentId}|${keyVersion}`,
  attachment: (projectId: string, secretId: string, attachmentId: string) =>
    `crypwt/attachment/v1|${projectId}|${secretId}|${attachmentId}`,
  attachmentMeta: (projectId: string, secretId: string, attachmentId: string) =>
    `crypwt/attachment-meta/v1|${projectId}|${secretId}|${attachmentId}`,
} as const;

export interface PasswordKeys {
  /** Sent to the server as the login credential. Reveals nothing about the KEK. */
  authKey: string;
  /** Wraps the account key. Never leaves the client. */
  kek: Uint8Array;
}

export async function derivePasswordKeys(
  password: string,
  kdfSalt: string,
  kdfParams: KdfParams,
): Promise<PasswordKeys> {
  const master = await deriveMasterKey(password, fromBase64Url(kdfSalt), kdfParams);
  const keys = {
    authKey: toBase64Url(deriveSubkey(master, 'crypwt/auth/v1')),
    kek: deriveSubkey(master, 'crypwt/kek/v1'),
  };
  wipe(master);
  return keys;
}

export interface PasswordEnrollment {
  kdfSalt: string;
  kdfParams: KdfParams;
  authKey: string;
  wrappedAccountKey: string;
}

/** Wraps an account key under a (new) master password. Used at signup and password change. */
export async function enrollPassword(
  accountKey: Uint8Array,
  password: string,
  kdfParams: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<PasswordEnrollment> {
  const kdfSalt = toBase64Url(randomBytes(KDF_SALT_LENGTH));
  const { authKey, kek } = await derivePasswordKeys(password, kdfSalt, kdfParams);
  const wrappedAccountKey = encrypt(kek, accountKey, CONTEXT.accountKey);
  wipe(kek);
  return { kdfSalt, kdfParams, authKey, wrappedAccountKey };
}

export interface RecoveryKeys {
  recoveryAuthKey: string;
  recoveryKek: Uint8Array;
}

export function formatRecoveryKey(raw: Uint8Array): string {
  return base32Encode(raw)
    .match(/.{1,4}/g)!
    .join('-');
}

export function deriveRecoveryKeys(recoveryKey: string): RecoveryKeys {
  const raw = base32Decode(recoveryKey);
  if (raw.length !== KEY_LENGTH) throw new Error('invalid recovery key');
  const keys = {
    recoveryAuthKey: toBase64Url(deriveSubkey(raw, 'crypwt/recovery-auth/v1')),
    recoveryKek: deriveSubkey(raw, 'crypwt/recovery-kek/v1'),
  };
  wipe(raw);
  return keys;
}

export interface RecoveryEnrollment {
  /** Shown to the user once. Not stored anywhere. */
  recoveryKey: string;
  recoveryAuthKey: string;
  recoveryWrappedAccountKey: string;
}

export function enrollRecovery(accountKey: Uint8Array): RecoveryEnrollment {
  const recoveryKey = formatRecoveryKey(randomBytes(KEY_LENGTH));
  const { recoveryAuthKey, recoveryKek } = deriveRecoveryKeys(recoveryKey);
  const recoveryWrappedAccountKey = encrypt(recoveryKek, accountKey, CONTEXT.recoveryAccountKey);
  wipe(recoveryKek);
  return { recoveryKey, recoveryAuthKey, recoveryWrappedAccountKey };
}

export interface NewAccount extends PasswordEnrollment, RecoveryEnrollment {
  publicKey: string;
  wrappedPrivateKey: string;
  accountKey: Uint8Array;
  privateKey: Uint8Array;
}

export async function createAccount(
  password: string,
  kdfParams: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<NewAccount> {
  const accountKey = randomBytes(KEY_LENGTH);
  const keyPair = generateKeyPair();
  return {
    ...(await enrollPassword(accountKey, password, kdfParams)),
    ...enrollRecovery(accountKey),
    publicKey: toBase64Url(keyPair.publicKey),
    wrappedPrivateKey: encrypt(accountKey, keyPair.privateKey, CONTEXT.privateKey),
    accountKey,
    privateKey: keyPair.privateKey,
  };
}

export function unwrapAccountKey(kek: Uint8Array, wrappedAccountKey: string): Uint8Array {
  return decrypt(kek, wrappedAccountKey, CONTEXT.accountKey);
}

export function unwrapAccountKeyWithRecovery(
  recoveryKek: Uint8Array,
  recoveryWrappedAccountKey: string,
): Uint8Array {
  return decrypt(recoveryKek, recoveryWrappedAccountKey, CONTEXT.recoveryAccountKey);
}

export function unwrapPrivateKey(accountKey: Uint8Array, wrappedPrivateKey: string): Uint8Array {
  return decrypt(accountKey, wrappedPrivateKey, CONTEXT.privateKey);
}

export function generateProjectKey(): Uint8Array {
  return randomBytes(KEY_LENGTH);
}

export function wrapProjectKey(
  recipientPublicKey: string,
  projectKey: Uint8Array,
  projectId: string,
  keyVersion: number,
): string {
  return seal(
    fromBase64Url(recipientPublicKey),
    projectKey,
    CONTEXT.projectKey(projectId, keyVersion),
  );
}

export function unwrapProjectKey(
  privateKey: Uint8Array,
  wrappedProjectKey: string,
  projectId: string,
  keyVersion: number,
): Uint8Array {
  return unseal(privateKey, wrappedProjectKey, CONTEXT.projectKey(projectId, keyVersion));
}

export interface SecretLocator {
  projectId: string;
  secretId: string;
  version: number;
}

export function encryptSecret(projectKey: Uint8Array, at: SecretLocator, payload: unknown): string {
  return encrypt(
    projectKey,
    utf8Encode(JSON.stringify(payload)),
    CONTEXT.secret(at.projectId, at.secretId, at.version),
  );
}

export function decryptSecret(
  projectKey: Uint8Array,
  at: SecretLocator,
  ciphertext: string,
): unknown {
  const plaintext = decrypt(
    projectKey,
    ciphertext,
    CONTEXT.secret(at.projectId, at.secretId, at.version),
  );
  return JSON.parse(utf8Decode(plaintext));
}

/*
 * Attachments. Each file has its own random data key that encrypts the bytes and the
 * name/type. Only the data key is wrapped under the project key, so a key rotation re-wraps
 * a few bytes per file instead of re-encrypting the file. Contexts bind the file to its
 * project, secret and id, and the wrapped key to its project, id and key version.
 */

export interface AttachmentKeyLocator {
  projectId: string;
  attachmentId: string;
  keyVersion: number;
}

export interface AttachmentLocator {
  projectId: string;
  secretId: string;
  attachmentId: string;
}

export interface AttachmentMeta {
  name: string;
  type: string;
}

export function newAttachmentKey(): Uint8Array {
  return randomBytes(KEY_LENGTH);
}

export function wrapAttachmentKey(
  projectKey: Uint8Array,
  at: AttachmentKeyLocator,
  dataKey: Uint8Array,
): string {
  return encrypt(
    projectKey,
    dataKey,
    CONTEXT.attachmentKey(at.projectId, at.attachmentId, at.keyVersion),
  );
}

export function unwrapAttachmentKey(
  projectKey: Uint8Array,
  at: AttachmentKeyLocator,
  wrappedKey: string,
): Uint8Array {
  const key = decrypt(
    projectKey,
    wrappedKey,
    CONTEXT.attachmentKey(at.projectId, at.attachmentId, at.keyVersion),
  );
  if (key.length !== KEY_LENGTH) throw new DecryptionError('malformed attachment key');
  return key;
}

export function encryptAttachment(
  dataKey: Uint8Array,
  at: AttachmentLocator,
  bytes: Uint8Array,
): string {
  return encrypt(dataKey, bytes, CONTEXT.attachment(at.projectId, at.secretId, at.attachmentId));
}

export function decryptAttachment(
  dataKey: Uint8Array,
  at: AttachmentLocator,
  ciphertext: string,
): Uint8Array {
  return decrypt(
    dataKey,
    ciphertext,
    CONTEXT.attachment(at.projectId, at.secretId, at.attachmentId),
  );
}

export function encryptAttachmentMeta(
  dataKey: Uint8Array,
  at: AttachmentLocator,
  meta: AttachmentMeta,
): string {
  return encrypt(
    dataKey,
    utf8Encode(JSON.stringify({ name: meta.name, type: meta.type })),
    CONTEXT.attachmentMeta(at.projectId, at.secretId, at.attachmentId),
  );
}

export function decryptAttachmentMeta(
  dataKey: Uint8Array,
  at: AttachmentLocator,
  ciphertext: string,
): AttachmentMeta {
  const raw = JSON.parse(
    utf8Decode(
      decrypt(
        dataKey,
        ciphertext,
        CONTEXT.attachmentMeta(at.projectId, at.secretId, at.attachmentId),
      ),
    ),
  ) as Partial<AttachmentMeta>;
  return {
    name: typeof raw.name === 'string' ? raw.name : 'file',
    type: typeof raw.type === 'string' ? raw.type : '',
  };
}
