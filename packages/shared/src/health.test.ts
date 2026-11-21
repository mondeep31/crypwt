import { describe, expect, it, vi } from 'vitest';
import { analyzeSecrets, describeFinding, passwordFields, type HealthSecret } from './health';

describe('describeFinding', () => {
  it('explains each issue in one line', () => {
    expect(
      describeFinding({
        secretId: 'x',
        label: 'x',
        breached: { field: 'password', count: 1200 },
        weak: { field: 'password', score: 1, warning: null },
        reused: { count: 2, labels: ['a', 'b'], secretIds: ['a', 'b'] },
        stale: { days: 40, rotateAfterDays: 30 },
      }),
    ).toEqual([
      { issue: 'breached', detail: 'password seen in breaches 1,200 times' },
      { issue: 'weak', detail: 'password scores 1/4' },
      { issue: 'reused', detail: 'same value as a, b' },
      { issue: 'stale', detail: 'changed 40 days ago, rotate every 30' },
    ]);
  });
});

const NOW = new Date('2026-06-01T00:00:00Z');
const STRONG = 'v7#Qk9!wLm2@Zp8$Tr4x';

function secret(
  id: string,
  fields: Record<string, string>,
  extra: Partial<HealthSecret> & { rotateAfterDays?: number } = {},
): HealthSecret {
  const { rotateAfterDays, ...rest } = extra;
  return {
    id,
    label: id,
    type: 'login',
    updatedAt: NOW.toISOString(),
    payload: { fields, ...(rotateAfterDays ? { rotateAfterDays } : {}) },
    ...rest,
  };
}

async function sha1(value: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

/** A range response holding `password` (if given) among padding entries. */
function rangeFetch(password?: string, count = 42) {
  return vi.fn(async (url: string | URL | Request) => {
    const lines = [
      '0018A45C4D1DEF81644B54AB7F969B88D65:0',
      '00D4F6E8FA6EECAD2A3AA415EEC418D38EC:3',
    ];
    if (password) lines.push(`${(await sha1(password)).slice(5)}:${count}`);
    void url;
    return new Response(lines.join('\r\n'));
  });
}

describe('password health', () => {
  it('flags weak passwords and passes strong ones', async () => {
    const report = await analyzeSecrets(
      [
        secret('weak', { username: 'ana', password: 'password1' }),
        secret('strong', { password: STRONG }),
      ],
      { now: NOW },
    );
    expect(report.findings.map((f) => f.secretId)).toEqual(['weak']);
    expect(report.findings[0]!.weak).toMatchObject({ field: 'password' });
    expect(report.findings[0]!.weak!.score).toBeLessThan(3);
    expect(report.summary).toMatchObject({ checked: 2, weak: 1, affected: 1 });
  });

  it('picks password-like fields by type and key', () => {
    expect(
      passwordFields({ type: 'login', payload: { fields: { username: 'u', password: 'p' } } }),
    ).toEqual([['password', 'p']]);
    expect(
      passwordFields({
        type: 'env',
        payload: { fields: { DB_PASSWORD: 'a', API_SECRET: 'b', HOST: 'c', MULTI_PWD: 'x\ny' } },
      }).map(([k]) => k),
    ).toEqual(['DB_PASSWORD', 'API_SECRET']);
    expect(passwordFields({ type: 'api_key', payload: { fields: { key: 'k' } } })).toEqual([]);
  });

  it('finds values reused across secrets', async () => {
    const shared = 'a-shared-value-12345';
    const report = await analyzeSecrets(
      [
        secret('a', { password: shared }),
        secret('b', { key: shared }, { type: 'api_key' }),
        secret('c', { password: STRONG }),
        // Too short to count as reuse.
        secret('d', { password: 'short' }),
        secret('e', { password: 'short' }),
      ],
      { now: NOW, strength: () => ({ score: 4, warning: null }) },
    );
    const byId = Object.fromEntries(report.findings.map((f) => [f.secretId, f]));
    expect(byId.a!.reused).toEqual({ count: 1, labels: ['b'], secretIds: ['b'] });
    expect(byId.b!.reused).toEqual({ count: 1, labels: ['a'], secretIds: ['a'] });
    expect(byId.c).toBeUndefined();
    expect(byId.d).toBeUndefined();
    expect(report.summary.reused).toBe(2);
    // No plaintext ends up in the report.
    expect(JSON.stringify(report)).not.toContain(shared);
  });

  it('marks secrets stale after rotateAfterDays', async () => {
    const updated = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();
    const report = await analyzeSecrets(
      [
        secret('old', { password: STRONG }, { updatedAt: updated(40), rotateAfterDays: 30 }),
        secret(
          'fresh',
          { password: `${STRONG}x` },
          { updatedAt: updated(10), rotateAfterDays: 30 },
        ),
        secret('never', { password: `${STRONG}y` }, { updatedAt: updated(900) }),
      ],
      { now: NOW },
    );
    expect(report.findings).toEqual([
      { secretId: 'old', label: 'old', stale: { days: 40, rotateAfterDays: 30 } },
    ]);
  });

  it('checks breaches with only a five-character prefix', async () => {
    const fetchMock = rangeFetch('hunter2-but-longer', 1234);
    const report = await analyzeSecrets(
      [secret('pwned', { password: 'hunter2-but-longer' }), secret('clean', { password: STRONG })],
      { now: NOW, breachCheck: true, fetch: fetchMock as typeof fetch },
    );
    expect(report.findings.find((f) => f.secretId === 'pwned')!.breached).toEqual({
      field: 'password',
      count: 1234,
    });
    expect(report.findings.find((f) => f.secretId === 'clean')).toBeUndefined();
    expect(report.summary).toMatchObject({ breached: 1, breachChecked: true });

    for (const [url, init] of fetchMock.mock.calls as unknown as [string, RequestInit][]) {
      expect(url).toMatch(/^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/);
      expect(init.headers).toEqual({ 'Add-Padding': 'true' });
    }
    const sent = fetchMock.mock.calls.map(([url]) => String(url).slice(-5));
    expect(sent).toEqual([
      (await sha1('hunter2-but-longer')).slice(0, 5),
      (await sha1(STRONG)).slice(0, 5),
    ]);
  });

  it('asks once per prefix and ignores padding', async () => {
    const fetchMock = rangeFetch();
    const report = await analyzeSecrets(
      [secret('a', { password: STRONG }), secret('b', { password: STRONG })],
      { now: NOW, breachCheck: true, fetch: fetchMock as typeof fetch },
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(report.summary.breached).toBe(0);
  });

  it('makes no request when breach checking is off', async () => {
    const fetchMock = rangeFetch('password1');
    const off = await analyzeSecrets([secret('a', { password: 'password1' })], {
      now: NOW,
      fetch: fetchMock as typeof fetch,
    });
    const perSecret = await analyzeSecrets([secret('a', { password: 'password1' })], {
      now: NOW,
      breachCheck: () => false,
      fetch: fetchMock as typeof fetch,
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(off.summary.breachChecked).toBe(false);
    expect(perSecret.summary.breached).toBe(0);
  });

  it('reports a failed lookup without losing the other checks', async () => {
    const failing = vi.fn(async () => new Response('', { status: 503 }));
    const report = await analyzeSecrets([secret('a', { password: 'password1' })], {
      now: NOW,
      breachCheck: true,
      fetch: failing as typeof fetch,
    });
    expect(report.summary.breachError).toMatch(/503/);
    expect(report.summary.weak).toBe(1);
  });
});
