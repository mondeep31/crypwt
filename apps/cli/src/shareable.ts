import type { DecryptedSecret, ShareSelection, Vault, Project } from '@crypwt/shared';
import { isEnvKey } from '@crypwt/shared';

/** Something a share link can carry, named without its value. */
export interface Shareable {
  /** What a person or an agent picks by: an env key, or a secret's label. */
  name: string;
  /** `env` for a key inside an env secret, otherwise the secret's type. */
  kind: string;
  /** For env keys: the env secret it lives in. */
  secret?: string;
  secretId: string;
  key?: string;
}

/**
 * Every env key in the project, then every other secret by label. Names only: values are
 * decrypted to find the keys but never leave this function.
 */
export async function listShareables(vault: Vault, project: Project): Promise<Shareable[]> {
  const secrets: DecryptedSecret[] = await vault.readAll(project);
  const env = secrets.filter((s) => s.type === 'env');
  const keys: Shareable[] = env.flatMap((s) =>
    Object.keys(s.payload.fields)
      .filter(isEnvKey)
      .sort()
      .map((key) => ({ name: key, kind: 'env', secret: s.label, secretId: s.id, key })),
  );
  // With several env secrets, a key may appear in more than one: name it by both.
  const counts = new Map<string, number>();
  for (const k of keys) counts.set(k.name, (counts.get(k.name) ?? 0) + 1);
  for (const k of keys) if (counts.get(k.name)! > 1) k.name = `${k.secret}/${k.key}`;
  const others: Shareable[] = secrets
    .filter((s) => s.type !== 'env')
    .sort((a, b) => a.label.localeCompare(b.label))
    .map((s) => ({ name: s.label, kind: s.type, secretId: s.id }));
  return [...keys, ...others];
}

/** Groups picked items into what {@link Vault.shareBundle} takes: env keys per env secret. */
export function toSelection(picked: Shareable[]): ShareSelection[] {
  const bySecret = new Map<string, ShareSelection>();
  for (const item of picked) {
    const existing = bySecret.get(item.secretId);
    if (!item.key) {
      bySecret.set(item.secretId, { secretId: item.secretId });
    } else if (!existing) {
      bySecret.set(item.secretId, { secretId: item.secretId, keys: [item.key] });
    } else if (existing.keys) {
      existing.keys.push(item.key);
    }
  }
  return [...bySecret.values()];
}

/** Share expiry choices, in hours. */
export const SHARE_EXPIRES: Record<string, 1 | 24 | 168> = {
  '1h': 1,
  '24h': 24,
  '1d': 24,
  '7d': 168,
};
