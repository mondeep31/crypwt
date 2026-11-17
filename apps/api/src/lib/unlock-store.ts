import { Redis } from 'ioredis';

/**
 * Holds the server half of a web unlock window, keyed by session id.
 * Entries expire on their own; once one is gone the browser's stored copy can no longer be opened.
 */
export interface UnlockStore {
  put(sessionId: string, sealedKey: string, ttlMs: number): Promise<void>;
  /** The sealed key and how long it has left, or null once it has expired. */
  get(sessionId: string): Promise<{ sealedKey: string; ttlMs: number } | null>;
  delete(sessionId: string): Promise<void>;
  close(): Promise<void>;
}

const keyFor = (sessionId: string) => `crypwt:unlock:${sessionId}`;

export async function connectUnlockStore(url: string): Promise<UnlockStore> {
  const redis = new Redis(url, { lazyConnect: true, maxRetriesPerRequest: 3 });
  redis.on('error', (error: Error) => console.error('redis:', error.message));
  await redis.connect();

  return {
    async put(sessionId, sealedKey, ttlMs) {
      await redis.set(keyFor(sessionId), sealedKey, 'PX', ttlMs);
    },
    async get(sessionId) {
      const result = await redis.multi().get(keyFor(sessionId)).pttl(keyFor(sessionId)).exec();
      const sealedKey = result?.[0]?.[1];
      const ttlMs = result?.[1]?.[1];
      if (typeof sealedKey !== 'string' || typeof ttlMs !== 'number' || ttlMs <= 0) return null;
      return { sealedKey, ttlMs };
    },
    async delete(sessionId) {
      await redis.del(keyFor(sessionId));
    },
    async close() {
      await redis.quit();
    },
  };
}

/** In-process stand-in for tests. */
export function memoryUnlockStore(now: () => number = Date.now): UnlockStore {
  const entries = new Map<string, { sealedKey: string; expiresAt: number }>();
  return {
    async put(sessionId, sealedKey, ttlMs) {
      entries.set(sessionId, { sealedKey, expiresAt: now() + ttlMs });
    },
    async get(sessionId) {
      const entry = entries.get(sessionId);
      if (!entry) return null;
      const ttlMs = entry.expiresAt - now();
      if (ttlMs <= 0) {
        entries.delete(sessionId);
        return null;
      }
      return { sealedKey: entry.sealedKey, ttlMs };
    },
    async delete(sessionId) {
      entries.delete(sessionId);
    },
    async close() {
      entries.clear();
    },
  };
}
