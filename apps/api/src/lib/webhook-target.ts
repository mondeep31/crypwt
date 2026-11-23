import { lookup } from 'node:dns/promises';
import type { LookupFunction } from 'node:net';
import { BlockList, isIP } from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import { badRequest } from './http';

/**
 * A resolver that answers every name with one fixed address. Delivery connects through it,
 * so the request goes to the address that was checked and a second DNS answer cannot
 * redirect it. The URL is unchanged, so the Host header and the TLS certificate check
 * still use the webhook's own host name.
 */
export function pinnedLookup(address: string): LookupFunction {
  const family = isIP(address);
  return (_hostname, options, callback) => {
    if (options.all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
}

/** Posts to `url` and returns the status; the response body is discarded. */
async function post(url: string, init: RequestInit, pinnedAddress: string | null) {
  if (!pinnedAddress) {
    const response = await globalThis.fetch(url, init);
    await response.body?.cancel().catch(() => {});
    return { status: response.status };
  }
  const agent = new Agent({ connect: { lookup: pinnedLookup(pinnedAddress) } });
  try {
    const response = await undiciFetch(url, {
      ...(init as Parameters<typeof undiciFetch>[1]),
      dispatcher: agent,
    });
    await response.body?.cancel().catch(() => {});
    return { status: response.status };
  } finally {
    await agent.close().catch(() => {});
  }
}

/**
 * Network access used for webhooks. Tests swap these out so the suite never touches
 * the network; production uses the real resolver and fetch.
 */
export const outbound: {
  /** `pinnedAddress`, when set, is the only address the request may connect to. */
  fetch: (
    url: string,
    init: RequestInit,
    pinnedAddress: string | null,
  ) => Promise<{ status: number }>;
  lookup: (host: string) => Promise<{ address: string; family: number }[]>;
} = {
  fetch: post,
  lookup: (host) => lookup(host, { all: true, verbatim: true }),
};

const blocked = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], // "this network", unspecified
  ['10.0.0.0', 8],
  ['100.64.0.0', 10], // carrier-grade NAT
  ['127.0.0.0', 8],
  ['169.254.0.0', 16], // link-local, cloud metadata
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15], // benchmarking
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved, broadcast
] as const) {
  // BlockList also matches these against IPv4-mapped IPv6 addresses (::ffff:10.0.0.1).
  blocked.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['::', 128],
  ['::1', 128],
  ['64:ff9b::', 96], // NAT64
  ['fc00::', 7], // unique local
  ['fe80::', 10], // link-local
  ['ff00::', 8], // multicast
] as const) {
  blocked.addSubnet(net, prefix, 'ipv6');
}

export function isPrivateAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return blocked.check(address, 'ipv4');
  if (family === 6) return blocked.check(address, 'ipv6');
  return true;
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

/**
 * Refuses webhook targets that point inside the network the server sits in. Run when a
 * webhook is added and again before every delivery, since DNS answers can change.
 * Throws a 400 with the reason.
 */
export async function assertSafeWebhookUrl(raw: string, allowPrivate: boolean): Promise<URL> {
  return (await resolveWebhookTarget(raw, allowPrivate)).url;
}

/**
 * The checks of `assertSafeWebhookUrl`, plus the address that passed them, for delivery
 * to connect to. `address` is null when private targets are allowed: nothing to pin.
 */
export async function resolveWebhookTarget(
  raw: string,
  allowPrivate: boolean,
): Promise<{ url: URL; address: string | null }> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw badRequest('webhook URL is invalid', 'invalid_webhook_url');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (url.username || url.password) {
    throw badRequest('webhook URL must not contain credentials', 'invalid_webhook_url');
  }
  if (url.protocol !== 'https:') {
    if (!(url.protocol === 'http:' && allowPrivate && LOCAL_HOSTS.has(host))) {
      throw badRequest('webhook URL must use https', 'invalid_webhook_url');
    }
  }
  if (allowPrivate) return { url, address: null };

  let addresses: string[];
  if (isIP(host)) {
    addresses = [host];
  } else {
    try {
      addresses = (await outbound.lookup(host)).map((a) => a.address);
    } catch {
      throw badRequest(`cannot resolve ${host}`, 'invalid_webhook_url');
    }
    if (addresses.length === 0) throw badRequest(`cannot resolve ${host}`, 'invalid_webhook_url');
  }
  if (addresses.some(isPrivateAddress)) {
    throw badRequest(
      'webhook URL points to a private or internal address (set WEBHOOK_ALLOW_PRIVATE=true to allow)',
      'private_webhook_url',
    );
  }
  return { url, address: addresses[0]! };
}
