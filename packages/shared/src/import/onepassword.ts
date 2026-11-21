import { ImportError, loginItems, noteItem, splitTags, type ImportItem } from './common';
import { hasColumns, pick, readCsvTable } from './csv';

/**
 * A 1Password CSV export. Column names differ between app versions ("Url", "Website",
 * "URL"; "OTPAuth", "One-time password"; "Notes", "notesPlain"), so they are matched loosely.
 */
export function parseOnePassword(text: string): ImportItem[] {
  const table = readCsvTable(text);
  if (!hasColumns(table, 'title')) {
    throw new ImportError('not a 1Password CSV export (no "Title" column)');
  }
  return table.rows.flatMap((row) => {
    const label = pick(row, 'title', 'name');
    const notes = pick(row, 'notes', 'notesPlain', 'note');
    const tags = splitTags(pick(row, 'tags', 'tag'));
    const kind = pick(row, 'type', 'category').toLowerCase();
    const fields = {
      username: pick(row, 'username', 'user name', 'email'),
      password: pick(row, 'password'),
      url: pick(row, 'url', 'website', 'urls', 'login url'),
      totp: pick(row, 'otpauth', 'one-time password', 'otp', 'totp'),
    };
    if (kind.includes('note') && !fields.password && !fields.username) {
      return [noteItem(label, notes, tags)];
    }
    return loginItems({ label, notes, tags, ...fields });
  });
}
