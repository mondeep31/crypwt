import { ImportError, loginItems, noteItem, type ImportItem } from './common';
import { hasColumns, pick, readCsvTable } from './csv';

/** LastPass marks secure notes with this placeholder URL. */
const SECURE_NOTE_URL = 'http://sn';

/**
 * A LastPass CSV export: url, username, password, totp, extra, name, grouping, fav.
 * The folder ("grouping", nested with backslashes) becomes one tag with "/" between levels.
 */
export function parseLastPass(text: string): ImportItem[] {
  const table = readCsvTable(text);
  if (!hasColumns(table, 'name', 'url', 'password')) {
    throw new ImportError('not a LastPass CSV export (needs url, password and name columns)');
  }
  return table.rows.flatMap((row) => {
    const label = pick(row, 'name');
    const notes = pick(row, 'extra');
    const folder = pick(row, 'grouping')
      .split('\\')
      .map((part) => part.trim())
      .filter(Boolean)
      .join('/');
    const tags = folder ? [folder] : [];
    const url = pick(row, 'url');
    if (url.trim().toLowerCase() === SECURE_NOTE_URL) return [noteItem(label, notes, tags)];
    return loginItems({
      label,
      username: pick(row, 'username'),
      password: pick(row, 'password'),
      url,
      totp: pick(row, 'totp'),
      notes,
      tags,
    });
  });
}
