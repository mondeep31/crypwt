import { cleanTags, ImportError, loginItems, noteItem, uniqueKey, type ImportItem } from './common';

interface BitwardenField {
  name?: string | null;
  value?: string | null;
}

interface BitwardenItem {
  type?: number;
  name?: string | null;
  notes?: string | null;
  folderId?: string | null;
  collectionIds?: string[] | null;
  fields?: BitwardenField[] | null;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: { uri?: string | null }[] | null;
  } | null;
  card?: Record<string, string | null> | null;
  identity?: Record<string, string | null> | null;
  sshKey?: { privateKey?: string | null; publicKey?: string | null } | null;
}

interface BitwardenExport {
  encrypted?: boolean;
  folders?: { id: string; name: string }[];
  collections?: { id: string; name: string }[];
  items?: BitwardenItem[];
}

const TYPE = { login: 1, note: 2, card: 3, identity: 4, sshKey: 5 } as const;

/** "cardholderName" → "Cardholder name". */
function humanize(key: string): string {
  const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function customFields(
  sources: (Record<string, string | null | undefined> | null | undefined)[],
  fields: BitwardenField[],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const source of sources) {
    for (const [key, value] of Object.entries(source ?? {})) {
      if (typeof value === 'string' && value !== '') out[uniqueKey(out, humanize(key))] = value;
    }
  }
  for (const field of fields) {
    if (field.value) out[uniqueKey(out, (field.name ?? '').trim() || 'field')] = field.value;
  }
  return out;
}

/** An unencrypted Bitwarden JSON export ("File format: .json"). */
export function parseBitwarden(text: string): ImportItem[] {
  let data: BitwardenExport;
  try {
    data = JSON.parse(text.replace(/^\uFEFF/, '')) as BitwardenExport;
  } catch {
    throw new ImportError('not a Bitwarden JSON export (the file is not valid JSON)');
  }
  if (data.encrypted === true) {
    throw new ImportError(
      'this Bitwarden export is encrypted. Export again choosing "File format: .json" ' +
        '(not "encrypted"), import it, then delete the file.',
    );
  }
  if (!Array.isArray(data.items)) throw new ImportError('not a Bitwarden JSON export');

  const folders = new Map((data.folders ?? []).map((f) => [f.id, f.name]));
  const collections = new Map((data.collections ?? []).map((c) => [c.id, c.name]));

  return data.items.flatMap((item): ImportItem[] => {
    const label = item.name ?? '';
    const notes = item.notes ?? '';
    const tags = cleanTags([
      item.folderId ? folders.get(item.folderId) : undefined,
      ...(item.collectionIds ?? []).map((id) => collections.get(id)),
    ]);
    const fields = item.fields ?? [];
    switch (item.type) {
      case TYPE.login:
        return loginItems({
          label,
          username: item.login?.username ?? '',
          password: item.login?.password ?? '',
          url: item.login?.uris?.[0]?.uri ?? '',
          totp: item.login?.totp ?? '',
          notes,
          tags,
          extra: customFields([], fields),
        });
      case TYPE.sshKey: {
        const keyFields: Record<string, string> = {};
        if (item.sshKey?.privateKey) keyFields.private_key = item.sshKey.privateKey;
        if (item.sshKey?.publicKey) keyFields.public_key = item.sshKey.publicKey;
        return [
          {
            label,
            type: 'ssh_key',
            payload: { fields: keyFields, notes: notes || undefined, tags },
          },
        ];
      }
      case TYPE.card:
      case TYPE.identity: {
        const extra = customFields([item.card, item.identity], fields);
        if (Object.keys(extra).length === 0) return [noteItem(label, notes, tags)];
        return [
          { label, type: 'custom', payload: { fields: extra, notes: notes || undefined, tags } },
        ];
      }
      default: {
        // Secure notes, plus any type added later: keep the text and any custom fields.
        const extra = customFields([], fields);
        if (Object.keys(extra).length === 0) return [noteItem(label, notes, tags)];
        return [
          { label, type: 'custom', payload: { fields: extra, notes: notes || undefined, tags } },
        ];
      }
    }
  });
}
