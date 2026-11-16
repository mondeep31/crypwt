import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { base32Decode, base32Encode, randomBytes } from './bytes';

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

export interface TotpConfig {
  secret: Uint8Array;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  issuer?: string;
  account?: string;
}

const HASHES = { SHA1: sha1, SHA256: sha256, SHA512: sha512 } as const;

/** RFC 4226 HOTP. */
export function hotp(
  config: Pick<TotpConfig, 'secret' | 'algorithm' | 'digits'>,
  counter: number,
): string {
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const digest = hmac(HASHES[config.algorithm], config.secret, message);
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    (digest[offset + 1]! << 16) |
    (digest[offset + 2]! << 8) |
    digest[offset + 3]!;
  return (binary % 10 ** config.digits).toString().padStart(config.digits, '0');
}

export function totpCounter(period: number, nowMs: number = Date.now()): number {
  return Math.floor(nowMs / 1000 / period);
}

/** RFC 6238 TOTP. */
export function totp(config: TotpConfig, nowMs: number = Date.now()): string {
  return hotp(config, totpCounter(config.period, nowMs));
}

export function totpSecondsRemaining(period: number, nowMs: number = Date.now()): number {
  return period - (Math.floor(nowMs / 1000) % period);
}

/**
 * Returns the matched counter, or null. Callers that authenticate with this must
 * store the counter and reject anything not greater than it, to stop replay.
 */
export function verifyTotp(
  config: TotpConfig,
  code: string,
  nowMs: number = Date.now(),
  window = 1,
): number | null {
  const candidate = code.replace(/\s/g, '');
  if (!/^\d+$/.test(candidate) || candidate.length !== config.digits) return null;
  const current = totpCounter(config.period, nowMs);
  let matched: number | null = null;
  for (let step = -window; step <= window; step++) {
    const expected = hotp(config, current + step);
    let diff = 0;
    for (let i = 0; i < expected.length; i++)
      diff |= expected.charCodeAt(i) ^ candidate.charCodeAt(i);
    if (diff === 0) matched = current + step;
  }
  return matched;
}

/** Accepts an `otpauth://totp/...` URI or a bare base32 secret. */
export function parseTotp(input: string): TotpConfig {
  const trimmed = input.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth://')) {
    const secret = base32Decode(trimmed);
    if (secret.length === 0) throw new Error('empty TOTP secret');
    return { secret, algorithm: 'SHA1', digits: 6, period: 30 };
  }
  const url = new URL(trimmed);
  if (url.host.toLowerCase() !== 'totp') throw new Error('only TOTP is supported');
  const secretParam = url.searchParams.get('secret');
  if (!secretParam) throw new Error('otpauth URI has no secret');
  const algorithm = (url.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
  if (!(algorithm in HASHES)) throw new Error('unsupported TOTP algorithm');
  const digits = Number(url.searchParams.get('digits') ?? 6);
  const period = Number(url.searchParams.get('period') ?? 30);
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw new Error('invalid TOTP digits');
  if (!Number.isInteger(period) || period < 1 || period > 300)
    throw new Error('invalid TOTP period');
  const label = decodeURIComponent(url.pathname.replace(/^\//, ''));
  const [labelIssuer, account] = label.includes(':') ? label.split(/:(.*)/s) : [undefined, label];
  return {
    secret: base32Decode(secretParam),
    algorithm: algorithm as TotpAlgorithm,
    digits,
    period,
    issuer: url.searchParams.get('issuer') ?? labelIssuer,
    account: account?.trim() || undefined,
  };
}

export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

export function totpUri(secretBase32: string, account: string, issuer: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const query = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}
