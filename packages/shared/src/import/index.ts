import { parseBitwarden } from './bitwarden';
import { ImportError, type ImportFormat, type ImportItem } from './common';
import { exportItems, EXPORT_FILE_EXTENSION, openExport } from './crypwt';
import { headerKey, parseCsv } from './csv';
import { parseGenericCsv } from './generic';
import { parseKeePassXC } from './keepassxc';
import { parseLastPass } from './lastpass';
import { parseOnePassword } from './onepassword';

export * from './common';
export * from './crypwt';
export { formatCsv, parseCsv } from './csv';
export { parseBitwarden } from './bitwarden';
export { CSV_EXPORT_HEADER, parseGenericCsv, secretsToCsv } from './generic';
export { parseKeePassXC } from './keepassxc';
export { parseLastPass } from './lastpass';
export { parseOnePassword } from './onepassword';

/** Best-effort guess from the file name and content; null when nothing matches. */
export function detectFormat(fileName: string, text: string): ImportFormat | null {
  const name = fileName.toLowerCase();
  if (name.endsWith(EXPORT_FILE_EXTENSION)) return 'crypwt';
  const body = text.replace(/^\uFEFF/, '').trimStart();
  if (body.startsWith('{')) {
    try {
      const json = JSON.parse(body) as Record<string, unknown>;
      if (json.format === 'crypwt-export' || json.format === 'crypwt-export-encrypted') {
        return 'crypwt';
      }
      if (Array.isArray(json.items) || typeof json.encrypted === 'boolean') return 'bitwarden';
    } catch {
      return null;
    }
    return null;
  }
  let header: Set<string>;
  try {
    // Only the header row matters; cut the text so a large file is not parsed twice.
    header = new Set(
      (parseCsv(body.slice(0, 4096).split(/\r?\n/)[0] ?? '')[0] ?? []).map(headerKey),
    );
  } catch {
    return null;
  }
  if (header.size === 0) return null;
  if (header.has('grouping') && header.has('extra')) return 'lastpass';
  if (header.has('group') && header.has('title')) return 'keepassxc';
  if (
    header.has('title') &&
    ['otpauth', 'onetimepassword', 'website', 'notesplain', 'url'].some((h) => header.has(h))
  ) {
    return '1password';
  }
  if (['label', 'name', 'title'].some((h) => header.has(h))) return 'csv';
  return null;
}

/**
 * Parses an export from another manager (or crypwt) into items to create. Everything stays
 * on this device; `password` opens an encrypted crypwt export.
 */
export async function parseImport(
  format: ImportFormat,
  text: string,
  password?: string,
): Promise<ImportItem[]> {
  switch (format) {
    case 'bitwarden':
      return parseBitwarden(text);
    case '1password':
      return parseOnePassword(text);
    case 'lastpass':
      return parseLastPass(text);
    case 'keepassxc':
      return parseKeePassXC(text);
    case 'csv':
      return parseGenericCsv(text);
    case 'crypwt':
      return exportItems(await openExport(text, password));
    default:
      throw new ImportError(`unknown import format "${String(format)}"`);
  }
}
