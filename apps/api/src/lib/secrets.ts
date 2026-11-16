import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { argon2id, argon2Verify } from 'hash-wasm';

export type TokenKind = 'session' | 'api' | 'invite' | 'recovery';
const PREFIX: Record<TokenKind, string> = {
  session: 'cws_',
  api: 'cwt_',
  invite: 'cwi_',
  recovery: 'cwr_',
};

export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/** 256 bits from the OS CSPRNG. Only the SHA-256 is stored, so a database leak yields no usable token. */
export function newToken(kind: TokenKind): { token: string; hash: string } {
  const token = PREFIX[kind] + randomBytes(32).toString('base64url');
  return { token, hash: hashToken(token) };
}

export function isTokenOfKind(token: string, kind: TokenKind): boolean {
  return token.startsWith(PREFIX[kind]);
}

/**
 * The credential is already a high-entropy key derived client-side with Argon2id.
 * Hashing again means a stolen database cannot be replayed as a login.
 */
export async function hashCredential(credential: string): Promise<string> {
  return argon2id({
    password: credential,
    salt: randomBytes(16),
    memorySize: 19 * 1024,
    iterations: 2,
    parallelism: 1,
    hashLength: 32,
    outputType: 'encoded',
  });
}

export async function verifyCredential(credential: string, encoded: string): Promise<boolean> {
  try {
    return await argon2Verify({ password: credential, hash: encoded });
  } catch {
    return false;
  }
}

let dummyHash: Promise<string> | undefined;
/** Burns the same time as a real verification, so unknown accounts are not distinguishable by latency. */
export async function verifyDummy(credential: string): Promise<false> {
  dummyHash ??= hashCredential(randomBytes(32).toString('base64url'));
  await verifyCredential(credential, await dummyHash);
  return false;
}

/** AES-256-GCM for data the server itself must read back, such as account 2FA seeds. */
export function sealServerSide(key: Buffer, plaintext: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return `s1.${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url')}`;
}

export function openServerSide(key: Buffer, sealed: string): string {
  if (!sealed.startsWith('s1.')) throw new Error('unsupported server ciphertext');
  const raw = Buffer.from(sealed.slice(3), 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
}

/** Stable per-email salt for accounts that do not exist, so prelogin does not reveal which emails are registered. */
export function decoySalt(key: Buffer, email: string): string {
  return createHmac('sha256', key)
    .update(`decoy-salt:${email}`)
    .digest()
    .subarray(0, 16)
    .toString('base64url');
}

export function newRecoveryCode(): string {
  const raw = randomBytes(8).toString('hex');
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
}

export function normalizeRecoveryCode(code: string): string {
  return code.toLowerCase().replace(/[^0-9a-f]/g, '');
}
