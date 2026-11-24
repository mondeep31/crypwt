import { fromBase64Url, seal, utf8Encode } from '@crypwt/crypto';
import {
  CLI_LOGIN_CONTEXT,
  type Account,
  type CliLoginInfo,
  type CliLoginPoll,
  type CliLoginStart,
} from '@crypwt/shared';
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import type { Deps, UserRow } from '../context';
import { audit } from '../lib/audit';
import { HttpError, notFound } from '../lib/http';
import { createSession } from '../lib/sessions';
import { toAccount } from '../routes/auth';

/**
 * `crypwt login` approved in the dashboard.
 *
 * The CLI makes a one-time X25519 key pair and sends only the public key. The person opens the
 * approval page, checks that the code there matches the terminal, and approves. Their unlocked
 * dashboard seals the account key to the CLI's public key; the server adds a CLI session token,
 * also sealed to that key. The CLI collects both by polling. The server relays ciphertext only.
 */

export const CLI_LOGIN_TTL_MS = 10 * 60_000;
const POLL_INTERVAL_MS = 2_000;
/** No vowels or look-alikes: a code never spells a word or confuses 0/O, 1/I. */
const CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ23456789';

interface Pending {
  publicKey: string;
  deviceName: string;
  ip: string;
  createdAt: string;
  pollHash: string;
  status: 'pending' | 'approved' | 'denied';
  account?: Account;
  sealedToken?: string;
  sealedAccountKey?: string;
}

const storeKey = (code: string) => `cli-login:${code}`;
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

/** `bcdf-2345`, `BCDF2345` and `bcdf 2345` are all the same code. */
export function normalizeCode(code: string): string {
  const bare = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return bare.length === 8 ? `${bare.slice(0, 4)}-${bare.slice(4)}` : bare;
}

function newCode(): string {
  const chars = Array.from({ length: 8 }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]);
  return `${chars.slice(0, 4).join('')}-${chars.slice(4).join('')}`;
}

async function load(deps: Deps, code: string): Promise<{ pending: Pending; ttlMs: number } | null> {
  const entry = await deps.unlocks.get(storeKey(normalizeCode(code)));
  if (!entry) return null;
  return { pending: JSON.parse(entry.sealedKey) as Pending, ttlMs: entry.ttlMs };
}

async function save(deps: Deps, code: string, pending: Pending, ttlMs: number): Promise<void> {
  await deps.unlocks.put(storeKey(code), JSON.stringify(pending), ttlMs);
}

export async function startCliLogin(
  deps: Deps,
  input: { publicKey: string; deviceName: string; ip: string },
): Promise<CliLoginStart> {
  const code = newCode();
  const pollSecret = randomBytes(32).toString('base64url');
  const now = Date.now();
  await save(
    deps,
    code,
    {
      publicKey: input.publicKey,
      deviceName: input.deviceName,
      ip: input.ip,
      createdAt: new Date(now).toISOString(),
      pollHash: sha256(pollSecret),
      status: 'pending',
    },
    CLI_LOGIN_TTL_MS,
  );
  const verifyUrl = `${deps.config.webOrigin}/cli-login?code=${encodeURIComponent(code)}`;
  return {
    code,
    pollSecret,
    verifyUrl,
    expiresAt: new Date(now + CLI_LOGIN_TTL_MS).toISOString(),
    intervalMs: POLL_INTERVAL_MS,
  };
}

const expired = () =>
  new HttpError(410, 'cli_login_expired', 'this login request expired, run crypwt login again');

/** For the approval page. */
export async function describeCliLogin(deps: Deps, code: string): Promise<CliLoginInfo> {
  const found = await load(deps, code);
  if (!found || found.pending.status !== 'pending')
    throw notFound('no waiting login with that code');
  const { pending, ttlMs } = found;
  return {
    code: normalizeCode(code),
    deviceName: pending.deviceName,
    publicKey: pending.publicKey,
    ip: pending.ip,
    createdAt: pending.createdAt,
    expiresAt: new Date(Date.now() + ttlMs).toISOString(),
  };
}

export async function approveCliLogin(
  deps: Deps,
  code: string,
  user: UserRow,
  sealedAccountKey: string,
  ip: string,
): Promise<void> {
  const normalized = normalizeCode(code);
  const found = await load(deps, normalized);
  if (!found || found.pending.status !== 'pending') throw expired();
  const { pending, ttlMs } = found;

  const token = await createSession(deps.db, user.id, 'cli', {
    ip: pending.ip,
    userAgent: `crypwt-cli (${pending.deviceName})`,
  });
  const publicKey = fromBase64Url(pending.publicKey);
  await save(
    deps,
    normalized,
    {
      ...pending,
      status: 'approved',
      account: toAccount(user),
      // Even the token is sealed: what waits in Redis is useless without the CLI's private key.
      sealedToken: seal(publicKey, utf8Encode(token), CLI_LOGIN_CONTEXT.token),
      sealedAccountKey,
    },
    ttlMs,
  );
  await audit(
    deps.db,
    { user, via: 'web', ip },
    { action: 'account.login', target: `cli ${pending.deviceName}` },
  );
}

export async function denyCliLogin(deps: Deps, code: string): Promise<void> {
  const normalized = normalizeCode(code);
  const found = await load(deps, normalized);
  if (!found || found.pending.status !== 'pending') return;
  await save(deps, normalized, { ...found.pending, status: 'denied' }, found.ttlMs);
}

export async function pollCliLogin(
  deps: Deps,
  code: string,
  pollSecret: string,
): Promise<CliLoginPoll> {
  const normalized = normalizeCode(code);
  const found = await load(deps, normalized);
  if (!found) throw expired();
  const { pending } = found;
  const given = Buffer.from(sha256(pollSecret));
  const expected = Buffer.from(pending.pollHash);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw expired();

  if (pending.status === 'pending') return { status: 'pending' };
  // Approved or denied, the request is answered once and then gone.
  await deps.unlocks.delete(storeKey(normalized));
  if (pending.status === 'denied') return { status: 'denied' };
  return {
    status: 'approved',
    account: pending.account!,
    sealedToken: pending.sealedToken!,
    sealedAccountKey: pending.sealedAccountKey!,
  };
}
