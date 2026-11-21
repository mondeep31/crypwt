import { isSensitive as defaultIsSensitive } from './secret-types';
import type { DecryptedSecret } from './vault';

/**
 * Password health, computed entirely on the client from decrypted secrets.
 * Nothing here is sent to the crypwt server. The only network request is the optional
 * Have I Been Pwned range lookup, which receives the first five hex characters of a SHA-1.
 */

export type HealthSecret = Pick<DecryptedSecret, 'id' | 'label' | 'type' | 'payload' | 'updatedAt'>;

export interface StrengthResult {
  /** 0 (guessable) to 4 (very strong), as zxcvbn scores it. */
  score: number;
  warning: string | null;
}
export type StrengthChecker = (password: string, userInputs?: string[]) => StrengthResult;

export interface HealthFinding {
  secretId: string;
  label: string;
  /** The weakest password-like field. */
  weak?: { field: string; score: number; warning: string | null };
  /** Other secrets holding at least one identical sensitive value. */
  reused?: { count: number; labels: string[]; secretIds: string[] };
  /** Days since the last change, past the secret's own rotateAfterDays. */
  stale?: { days: number; rotateAfterDays: number };
  /** Times the password appears in known breaches (the highest across its fields). */
  breached?: { field: string; count: number };
}

export interface HealthSummary {
  /** Secrets looked at. */
  checked: number;
  weak: number;
  reused: number;
  stale: number;
  breached: number;
  /** Secrets with at least one issue. */
  affected: number;
  /** Whether any secret was checked against breaches. */
  breachChecked: boolean;
  /** Set when the breach lookup failed; the other checks still ran. */
  breachError?: string;
}

export interface HealthReport {
  /** Only secrets with at least one issue, in input order. */
  findings: HealthFinding[];
  summary: HealthSummary;
}

export interface AnalyzeOptions<T extends HealthSecret = HealthSecret> {
  /** Whether to look passwords up in Have I Been Pwned. Off unless the org policy allows it. */
  breachCheck?: boolean | ((secret: T) => boolean);
  /** Injected for tests; defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Defaults to zxcvbn, loaded on first use. */
  strength?: StrengthChecker;
  /** Defaults to the built-in type definitions (unknown fields count as sensitive). */
  isSensitive?: (type: string, field: string) => boolean;
  now?: Date;
}

export const WEAK_SCORE = 3;
export const MIN_REUSE_LENGTH = 8;
export const HIBP_RANGE_URL = 'https://api.pwnedpasswords.com/range/';

const PASSWORD_KEY = /pass(word)?|pwd|secret/i;
const DAY = 86_400_000;

/** Fields whose value is a password a person chose: checked for strength and breaches. */
export function passwordFields(
  secret: Pick<HealthSecret, 'type' | 'payload'>,
  isSensitive: (type: string, field: string) => boolean = defaultIsSensitive,
): [string, string][] {
  return Object.entries(secret.payload.fields).filter(([key, value]) => {
    if (!value || value.includes('\n')) return false;
    if (secret.type === 'login') return key === 'password';
    return isSensitive(secret.type, key) && PASSWORD_KEY.test(key);
  });
}

/** Values compared across secrets for reuse: any sensitive single-line value long enough. */
function reusableValues(
  secret: HealthSecret,
  isSensitive: (type: string, field: string) => boolean,
): string[] {
  return Object.entries(secret.payload.fields)
    .filter(
      ([key, value]) =>
        value.length >= MIN_REUSE_LENGTH && !value.includes('\n') && isSensitive(secret.type, key),
    )
    .map(([, value]) => value);
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function digest(algorithm: 'SHA-1' | 'SHA-256', value: string): Promise<string> {
  return toHex(await crypto.subtle.digest(algorithm, new TextEncoder().encode(value)));
}

const WARNINGS: Record<string, string> = {
  straightRow: 'Straight rows of keys are easy to guess.',
  keyPattern: 'Short keyboard patterns are easy to guess.',
  simpleRepeat: 'Repeated characters like "aaa" are easy to guess.',
  extendedRepeat: 'Repeated character patterns like "abcabcabc" are easy to guess.',
  sequences: 'Common character sequences like "abc" are easy to guess.',
  recentYears: 'Recent years are easy to guess.',
  dates: 'Dates are easy to guess.',
  topTen: 'This is a heavily used password.',
  topHundred: 'This is a frequently used password.',
  common: 'This is a commonly used password.',
  similarToCommon: 'This is similar to a commonly used password.',
  wordByItself: 'Single words are easy to guess.',
  namesByThemselves: 'Single names or surnames are easy to guess.',
  commonNames: 'Common names and surnames are easy to guess.',
  userInputs: 'It contains details from the secret itself.',
  pwned: 'This password appears in a data breach.',
};

let zxcvbnLoad: Promise<StrengthChecker> | undefined;

/** zxcvbn with the common dictionaries, imported lazily so it stays out of main bundles. */
export function loadStrengthChecker(): Promise<StrengthChecker> {
  zxcvbnLoad ??= Promise.all([import('@zxcvbn-ts/core'), import('@zxcvbn-ts/language-common')])
    .then(([core, common]) => {
      const zxcvbn = new core.ZxcvbnFactory({
        dictionary: common.dictionary,
        graphs: common.adjacencyGraphs,
        useLevenshteinDistance: true,
      });
      return (password: string, userInputs: string[] = []) => {
        const result = zxcvbn.check(password, userInputs);
        const key = result.feedback.warning;
        return { score: result.score, warning: key ? (WARNINGS[key] ?? null) : null };
      };
    })
    .catch((error: unknown) => {
      zxcvbnLoad = undefined;
      throw error;
    });
  return zxcvbnLoad;
}

/**
 * Looks SHA-1 hashes up with the k-anonymity range API: only the first five hex characters
 * leave the device, and suffixes are compared here. One request per prefix.
 */
export function createBreachChecker(fetchImpl: typeof fetch = globalThis.fetch) {
  const ranges = new Map<string, Promise<Map<string, number>>>();
  const range = (prefix: string) => {
    let pending = ranges.get(prefix);
    if (!pending) {
      pending = fetchImpl(HIBP_RANGE_URL + prefix, { headers: { 'Add-Padding': 'true' } }).then(
        async (response) => {
          if (!response.ok) throw new Error(`breach check failed (HTTP ${response.status})`);
          const counts = new Map<string, number>();
          for (const line of (await response.text()).split('\n')) {
            const [suffix, count] = line.trim().split(':');
            const n = Number(count);
            // Padding entries carry a zero count.
            if (suffix && n > 0) counts.set(suffix.toUpperCase(), n);
          }
          return counts;
        },
      );
      ranges.set(prefix, pending);
      pending.catch(() => ranges.delete(prefix));
    }
    return pending;
  };
  /** How often the password appears in known breaches; 0 if never. */
  return async (password: string): Promise<number> => {
    const hash = (await digest('SHA-1', password)).toUpperCase();
    return (await range(hash.slice(0, 5))).get(hash.slice(5)) ?? 0;
  };
}

export async function analyzeSecrets<T extends HealthSecret>(
  secrets: readonly T[],
  options: AnalyzeOptions<T> = {},
): Promise<HealthReport> {
  const isSensitive = options.isSensitive ?? defaultIsSensitive;
  const now = (options.now ?? new Date()).getTime();
  const wantsBreachCheck = (s: T) =>
    typeof options.breachCheck === 'function'
      ? options.breachCheck(s)
      : options.breachCheck === true;
  const withPasswords = secrets.map((s) => passwordFields(s, isSensitive));
  const strength =
    options.strength ??
    (withPasswords.some((f) => f.length > 0) ? await loadStrengthChecker() : undefined);

  const findings = new Map<string, HealthFinding>(
    secrets.map((s) => [s.id, { secretId: s.id, label: s.label }]),
  );

  // Reuse: grouped by SHA-256 so no structure here holds a value in plaintext.
  const holders = new Map<string, Set<number>>();
  for (const [index, secret] of secrets.entries()) {
    for (const value of reusableValues(secret, isSensitive)) {
      const hash = await digest('SHA-256', value);
      const set = holders.get(hash) ?? new Set<number>();
      set.add(index);
      holders.set(hash, set);
    }
  }
  const sharesWith = new Map<number, Set<number>>();
  for (const set of holders.values()) {
    if (set.size < 2) continue;
    for (const index of set) {
      const others = sharesWith.get(index) ?? new Set<number>();
      for (const other of set) if (other !== index) others.add(other);
      sharesWith.set(index, others);
    }
  }
  for (const [index, others] of sharesWith) {
    const list = [...others].sort((a, b) => a - b).map((i) => secrets[i]!);
    findings.get(secrets[index]!.id)!.reused = {
      count: list.length,
      labels: list.map((s) => s.label),
      secretIds: list.map((s) => s.id),
    };
  }

  let breachChecked = false;
  let breachError: string | undefined;
  const breaches = createBreachChecker(options.fetch);

  for (const [index, secret] of secrets.entries()) {
    const finding = findings.get(secret.id)!;
    const fields = withPasswords[index]!;

    const rotateAfterDays = secret.payload.rotateAfterDays;
    if (rotateAfterDays) {
      const days = Math.floor((now - Date.parse(secret.updatedAt)) / DAY);
      if (days >= rotateAfterDays) finding.stale = { days, rotateAfterDays };
    }

    if (strength) {
      const hints = [secret.label, secret.payload.fields.username ?? ''].filter(Boolean);
      for (const [field, value] of fields) {
        const result = strength(value, hints);
        if (result.score < WEAK_SCORE && (!finding.weak || result.score < finding.weak.score)) {
          finding.weak = { field, score: result.score, warning: result.warning };
        }
      }
    }

    if (fields.length > 0 && !breachError && wantsBreachCheck(secret)) {
      breachChecked = true;
      try {
        for (const [field, value] of fields) {
          const count = await breaches(value);
          if (count > 0 && count > (finding.breached?.count ?? 0)) {
            finding.breached = { field, count };
          }
        }
      } catch (error) {
        breachError = error instanceof Error ? error.message : String(error);
      }
    }
  }

  const issues = [...findings.values()].filter((f) => f.weak || f.reused || f.stale || f.breached);
  return {
    findings: issues,
    summary: {
      checked: secrets.length,
      weak: issues.filter((f) => f.weak).length,
      reused: issues.filter((f) => f.reused).length,
      stale: issues.filter((f) => f.stale).length,
      breached: issues.filter((f) => f.breached).length,
      affected: issues.length,
      breachChecked,
      ...(breachError ? { breachError } : {}),
    },
  };
}

export type HealthIssue = 'weak' | 'reused' | 'breached' | 'stale';
/** Most serious first. */
export const HEALTH_ISSUES: readonly HealthIssue[] = ['breached', 'weak', 'reused', 'stale'];

const plural = (n: number, word: string) =>
  `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

/** One line of explanation per issue on a finding, for lists and tables. */
export function describeFinding(finding: HealthFinding): { issue: HealthIssue; detail: string }[] {
  const lines: { issue: HealthIssue; detail: string }[] = [];
  if (finding.breached) {
    const { field, count } = finding.breached;
    lines.push({ issue: 'breached', detail: `${field} seen in breaches ${plural(count, 'time')}` });
  }
  if (finding.weak) {
    const { field, score, warning } = finding.weak;
    lines.push({
      issue: 'weak',
      detail: `${field} scores ${score}/4${warning ? ` — ${warning}` : ''}`,
    });
  }
  if (finding.reused) {
    lines.push({ issue: 'reused', detail: `same value as ${finding.reused.labels.join(', ')}` });
  }
  if (finding.stale) {
    const { days, rotateAfterDays } = finding.stale;
    lines.push({
      issue: 'stale',
      detail: `changed ${plural(days, 'day')} ago, rotate every ${rotateAfterDays}`,
    });
  }
  return lines;
}
