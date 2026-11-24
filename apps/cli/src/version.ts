/** Set at build time from git history (scripts/version.mjs); source runs report the base. */
declare const __CRYPWT_VERSION__: string | undefined;

export const VERSION =
  (typeof __CRYPWT_VERSION__ !== 'undefined' && __CRYPWT_VERSION__) || '0.1.0-dev';

/** Compares dotted versions numerically: 0.1.10 is newer than 0.1.9. */
export function isNewer(candidate: string, current: string): boolean {
  const parse = (v: string) =>
    v
      .split(/[.+-]/)
      .slice(0, 3)
      .map((n) => Number.parseInt(n, 10) || 0);
  const [a, b] = [parse(candidate), parse(current)];
  for (let i = 0; i < 3; i++) {
    if (a[i]! !== b[i]!) return a[i]! > b[i]!;
  }
  return false;
}
