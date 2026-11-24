/** Where to go after logging in or unlocking, e.g. back to a CLI login waiting for approval. */
const KEY = 'crypwt:return-to';

export function setReturnTo(path: string): void {
  try {
    sessionStorage.setItem(KEY, path);
  } catch {
    // Storage blocked: the person lands on the projects page instead.
  }
}

/** The remembered path, once; only same-origin paths are honoured. */
export function takeReturnTo(fallback = '/projects'): string {
  try {
    const path = sessionStorage.getItem(KEY);
    sessionStorage.removeItem(KEY);
    if (path && path.startsWith('/') && !path.startsWith('//')) return path;
  } catch {
    // Fall through.
  }
  return fallback;
}
