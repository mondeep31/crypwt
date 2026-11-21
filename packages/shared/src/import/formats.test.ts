import type { KdfParams } from '@crypwt/crypto';
import { describe, expect, it } from 'vitest';
import { secretPayloadSchema, validatePayload } from '../secret-types';
import {
  detectFormat,
  exportItems,
  openExport,
  parseBitwarden,
  parseGenericCsv,
  parseImport,
  parseKeePassXC,
  parseLastPass,
  parseOnePassword,
  prepareItems,
  sealExport,
  secretsToCsv,
  type ExportData,
  type ImportItem,
} from './index';

const FAST: KdfParams = {
  algorithm: 'argon2id',
  memoryKiB: 19 * 1024,
  iterations: 2,
  parallelism: 1,
};

/** Every parsed item must be something Vault.createSecret accepts. */
function expectValid(items: ImportItem[]) {
  for (const item of prepareItems(items)) {
    const payload = secretPayloadSchema.parse(item.payload);
    expect(validatePayload(item.type, payload), item.label).toBeNull();
  }
}

const bitwarden = JSON.stringify({
  encrypted: false,
  folders: [{ id: 'f1', name: 'Work' }],
  items: [
    {
      type: 1,
      name: 'GitHub',
      notes: 'recovery codes in drawer',
      folderId: 'f1',
      fields: [{ name: 'PIN', value: '1234', type: 1 }],
      login: {
        username: 'octo',
        password: 'p@ss',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [{ uri: 'https://github.com' }, { uri: 'https://gist.github.com' }],
      },
    },
    {
      type: 1,
      name: 'Plain',
      folderId: null,
      login: { username: 'u', password: 'pw', uris: [] },
    },
    { type: 2, name: 'Wifi', notes: 'password is on the router', secureNote: { type: 0 } },
    {
      type: 3,
      name: 'Visa',
      card: { cardholderName: 'A B', number: '4111', expMonth: '1', code: '123', brand: null },
    },
    { type: 4, name: 'Me', identity: { firstName: 'Ada', lastName: 'L', email: null } },
  ],
});

describe('bitwarden', () => {
  it('maps logins, notes, cards and identities, folders to tags, TOTP to its own item', () => {
    const items = parseBitwarden(bitwarden);
    expect(items.map((i) => [i.label, i.type])).toEqual([
      ['GitHub', 'custom'],
      ['GitHub (TOTP)', 'totp'],
      ['Plain', 'login'],
      ['Wifi', 'note'],
      ['Visa', 'custom'],
      ['Me', 'custom'],
    ]);
    // A login with custom fields keeps them, so it becomes a custom secret.
    expect(items[0]!.payload).toEqual({
      fields: { username: 'octo', password: 'p@ss', url: 'https://github.com', PIN: '1234' },
      notes: 'recovery codes in drawer',
      tags: ['Work'],
    });
    expect(items[1]!.payload).toEqual({ fields: { seed: 'JBSWY3DPEHPK3PXP' }, tags: ['Work'] });
    expect(items[2]!.payload).toEqual({ fields: { username: 'u', password: 'pw' } });
    expect(items[3]!.payload.fields).toEqual({ content: 'password is on the router' });
    expect(items[4]!.payload.fields).toEqual({
      'Cardholder name': 'A B',
      Number: '4111',
      'Exp month': '1',
      Code: '123',
    });
    expectValid(items);
  });

  it('refuses an encrypted export with a clear message', () => {
    expect(() => parseBitwarden(JSON.stringify({ encrypted: true, items: [] }))).toThrow(
      /encrypted/,
    );
    expect(() => parseBitwarden('not json')).toThrow(/not valid JSON/);
  });
});

describe('1password', () => {
  it('is tolerant of header names and splits tags', () => {
    const csv =
      '\uFEFFTitle,Website,Username,Password,One-time password,Notes,Tags,Type\n' +
      '"Bank, main",https://bank.example,me,"se""cret",,"two\nlines","finance; home",Login\n' +
      'Recipe,,,,,"secret sauce",,Secure Note\n' +
      'Router,http://192.168.1.1,admin,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,,,Login\n';
    const items = parseOnePassword(csv);
    expect(items.map((i) => [i.label, i.type])).toEqual([
      ['Bank, main', 'login'],
      ['Recipe', 'note'],
      ['Router', 'login'],
      ['Router (TOTP)', 'totp'],
    ]);
    expect(items[0]!.payload).toEqual({
      fields: { username: 'me', password: 'se"cret', url: 'https://bank.example' },
      notes: 'two\nlines',
      tags: ['finance', 'home'],
    });
    expectValid(items);
  });

  it('accepts the older column names', () => {
    const items = parseOnePassword('title,url,username,password,otpauth,notesPlain\nA,u,n,p,,x\n');
    expect(items[0]).toMatchObject({ type: 'login', payload: { notes: 'x' } });
  });
});

describe('lastpass', () => {
  it('maps secure notes, nested groupings and TOTP', () => {
    const csv =
      'url,username,password,totp,extra,name,grouping,fav\r\n' +
      'https://mail.example,me@x,pw,,,Mail,Personal\\Email,1\r\n' +
      'http://sn,,,,"NoteType:Server\nHost:db",DB notes,Work,0\r\n' +
      'https://a.example,a,,JBSWY3DPEHPK3PXP,,No password,,0\r\n';
    const items = parseLastPass(csv);
    expect(items.map((i) => [i.label, i.type, i.payload.tags])).toEqual([
      ['Mail', 'login', ['Personal/Email']],
      ['DB notes', 'note', ['Work']],
      ['No password', 'custom', undefined],
      ['No password (TOTP)', 'totp', undefined],
    ]);
    expect(items[1]!.payload.fields.content).toBe('NoteType:Server\nHost:db');
    expectValid(items);
  });
});

describe('keepassxc', () => {
  it('turns the group path into a tag without Root', () => {
    const csv =
      '"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n' +
      '"Root","Top","u","p","","","","0","",""\n' +
      '"Root/Servers/Prod","SSH box","root","pw","ssh://h","line1\nline2","","0","",""\n';
    const items = parseKeePassXC(csv);
    expect(items.map((i) => [i.label, i.payload.tags])).toEqual([
      ['Top', undefined],
      ['SSH box', ['Servers/Prod']],
    ]);
    expect(items[1]!.payload.notes).toBe('line1\nline2');
    expectValid(items);
  });
});

describe('generic csv', () => {
  it('reads common column names and reads back the crypwt CSV export', () => {
    const items = parseGenericCsv('name,user,password,website,notes,tags\nX,u,p,https://x,,a;b\n');
    expect(items[0]).toEqual({
      label: 'X',
      type: 'login',
      payload: { fields: { username: 'u', password: 'p', url: 'https://x' }, tags: ['a', 'b'] },
    });
    const csv = secretsToCsv([
      {
        label: 'db',
        type: 'login',
        payload: { fields: { username: 'u', password: 'p,"q"' }, tags: ['prod'] },
      },
      { label: 'memo', type: 'note', payload: { fields: { content: 'hello\nworld' } } },
      { label: 'stripe', type: 'api_key', payload: { fields: { key: 'sk_1' } } },
    ]);
    const back = parseGenericCsv(csv);
    expect(back.map((i) => [i.label, i.type, i.payload.fields])).toEqual([
      ['db', 'login', { username: 'u', password: 'p,"q"' }],
      ['memo', 'note', { content: 'hello\nworld' }],
      ['stripe', 'api_key', { key: 'sk_1' }],
    ]);
    expect(() => parseGenericCsv('foo,bar\n1,2\n')).toThrow(/label/);
  });
});

describe('labels and tags', () => {
  it('trims, shortens and de-duplicates labels against the project and the batch', () => {
    const long = 'x'.repeat(130);
    const items: ImportItem[] = [
      { label: '  GitHub ', type: 'note', payload: { fields: { content: 'a' } } },
      { label: 'GitHub', type: 'note', payload: { fields: { content: 'b' } } },
      { label: 'GitHub', type: 'note', payload: { fields: { content: 'c' } } },
      { label: long, type: 'note', payload: { fields: { content: 'd' } } },
      { label: long, type: 'note', payload: { fields: { content: 'e' } } },
      { label: '\n', type: 'note', payload: { fields: { content: 'f' } } },
    ];
    const labels = prepareItems(items, ['GitHub (2)']).map((i) => i.label);
    expect(labels.slice(0, 3)).toEqual(['GitHub', 'GitHub (3)', 'GitHub (4)']);
    expect(labels[3]).toBe('x'.repeat(120));
    expect(labels[4]).toBe(`${'x'.repeat(116)} (2)`);
    expect(labels[5]).toBe('Untitled');
    expect(prepareItems(items, ['GitHub'])[0]!.label).toBe('GitHub (2)');
  });

  it('cuts tags to the schema limits', () => {
    const tags = Array.from({ length: 25 }, (_, i) => `tag-${i}-${'y'.repeat(50)}`);
    const [item] = prepareItems([
      { label: 'a', type: 'note', payload: { fields: { content: 'a' }, tags } },
    ]);
    expect(item!.payload.tags).toHaveLength(20);
    expect(item!.payload.tags![0]!.length).toBe(40);
    expect(() => secretPayloadSchema.parse(item!.payload)).not.toThrow();
  });
});

describe('detectFormat', () => {
  it('recognises each format', () => {
    expect(detectFormat('export.json', bitwarden)).toBe('bitwarden');
    expect(detectFormat('a.cwtx', '')).toBe('crypwt');
    expect(detectFormat('a.json', '{"format":"crypwt-export-encrypted"}')).toBe('crypwt');
    expect(detectFormat('lp.csv', 'url,username,password,totp,extra,name,grouping,fav\n')).toBe(
      'lastpass',
    );
    expect(detectFormat('k.csv', '"Group","Title","Username","Password","URL","Notes"\n')).toBe(
      'keepassxc',
    );
    expect(detectFormat('1p.csv', '\uFEFFTitle,Url,Username,Password,OTPAuth,Notes\n')).toBe(
      '1password',
    );
    expect(detectFormat('x.csv', 'label,username,password\n')).toBe('csv');
    expect(detectFormat('x.txt', 'hello world')).toBeNull();
  });
});

describe('crypwt export files', () => {
  const data: ExportData = {
    format: 'crypwt-export',
    version: 1,
    exportedAt: '2026-01-01T00:00:00.000Z',
    projects: [
      {
        name: 'one',
        description: '',
        secrets: [
          {
            label: 'a',
            type: 'login',
            payload: { fields: { password: 'p' }, tags: ['t'], rotateAfterDays: 30 },
            attachments: [{ name: 'f.bin', type: '', data: 'AAEC/w==' }],
          },
        ],
      },
      { name: 'two', description: 'd', secrets: [] },
    ],
  };

  it('opens a sealed export with its password, and needs one', async () => {
    const sealed = JSON.stringify(await sealExport(data, 'export pw', FAST));
    expect(sealed).not.toContain('"a"');
    await expect(openExport(sealed)).rejects.toThrow(/password/);
    await expect(openExport(sealed, 'nope')).rejects.toThrow(/wrong export password/);
    const items = await parseImport('crypwt', sealed, 'export pw');
    expect(items).toEqual([
      {
        label: 'a',
        type: 'login',
        project: 'one',
        payload: { fields: { password: 'p' }, tags: ['t'], rotateAfterDays: 30 },
        attachments: [{ name: 'f.bin', type: '', bytes: new Uint8Array([0, 1, 2, 255]) }],
      },
    ]);
    expect(exportItems(await openExport(JSON.stringify(data)))).toHaveLength(1);
  });
});
