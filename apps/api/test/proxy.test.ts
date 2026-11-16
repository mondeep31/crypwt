import { afterEach, describe, expect, it } from 'vitest';
import { RateLimiter } from '../src/lib/rate-limit';
import { createHarness, type Harness } from './harness';

let h: Harness;
afterEach(() => h.close());

async function exhaust(headers: Record<string, string>) {
  let status = 200;
  for (let i = 0; i < 31; i++)
    status = (await h.request('/v1/auth/signup-mode', { headers })).status;
  return status;
}

describe('client address', () => {
  it('ignores X-Forwarded-For unless a proxy is trusted', async () => {
    h = await createHarness({ trustProxy: 0 }, new RateLimiter());
    expect(await exhaust({ 'x-forwarded-for': '203.0.113.1' })).toBe(429);
    // A different claimed address does not get a fresh allowance.
    expect(
      (await h.request('/v1/auth/signup-mode', { headers: { 'x-forwarded-for': '203.0.113.2' } }))
        .status,
    ).toBe(429);
  });

  it('reads the entry added by the trusted proxy, not one the client supplied', async () => {
    h = await createHarness({ trustProxy: 1 }, new RateLimiter());
    expect(await exhaust({ 'x-forwarded-for': '198.51.100.7' })).toBe(429);
    const spoofed = await h.request('/v1/auth/signup-mode', {
      headers: { 'x-forwarded-for': '203.0.113.9, 198.51.100.7' },
    });
    expect(spoofed.status).toBe(429);
    const other = await h.request('/v1/auth/signup-mode', {
      headers: { 'x-forwarded-for': '198.51.100.8' },
    });
    expect(other.status).toBe(200);
  });
});
