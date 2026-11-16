import { argon2id } from 'hash-wasm';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8Encode } from './bytes';

export interface KdfParams {
  algorithm: 'argon2id';
  memoryKiB: number;
  iterations: number;
  parallelism: number;
}

/** OWASP-recommended floor is 19 MiB / t=2. Defaults sit well above it. */
export const DEFAULT_KDF_PARAMS: KdfParams = {
  algorithm: 'argon2id',
  memoryKiB: 64 * 1024,
  iterations: 3,
  parallelism: 1,
};

export const MIN_KDF_PARAMS = { memoryKiB: 19 * 1024, iterations: 2 } as const;

export const KDF_SALT_LENGTH = 16;

/**
 * Refuses parameters below the floor. The server supplies these at login,
 * so a hostile server must not be able to downgrade the work factor.
 */
export function assertKdfParams(params: KdfParams): void {
  if (
    params.algorithm !== 'argon2id' ||
    !Number.isInteger(params.memoryKiB) ||
    !Number.isInteger(params.iterations) ||
    !Number.isInteger(params.parallelism) ||
    params.memoryKiB < MIN_KDF_PARAMS.memoryKiB ||
    params.memoryKiB > 1024 * 1024 ||
    params.iterations < MIN_KDF_PARAMS.iterations ||
    params.iterations > 20 ||
    params.parallelism < 1 ||
    params.parallelism > 8
  ) {
    throw new Error('unacceptable key derivation parameters');
  }
}

export async function deriveMasterKey(
  password: string,
  salt: Uint8Array,
  params: KdfParams,
): Promise<Uint8Array> {
  assertKdfParams(params);
  if (salt.length < KDF_SALT_LENGTH) throw new Error('salt too short');
  return argon2id({
    password: password.normalize('NFKC'),
    salt,
    memorySize: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: 32,
    outputType: 'binary',
  });
}

/** Domain-separated subkey from 32 bytes of key material. */
export function deriveSubkey(keyMaterial: Uint8Array, info: string, salt?: Uint8Array): Uint8Array {
  return hkdf(sha256, keyMaterial, salt, utf8Encode(info), 32);
}
