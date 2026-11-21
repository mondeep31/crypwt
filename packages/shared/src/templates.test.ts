import { describe, expect, it } from 'vitest';
import { orgTemplatesRequest, secretTypeSchema, type OrgTemplate } from './schemas';
import { isSensitive, secretType, validatePayload } from './secret-types';

const database: OrgTemplate = {
  id: 'database',
  name: 'Database',
  fields: [
    { key: 'host', label: 'Host', sensitive: false, required: true },
    { key: 'password', label: 'Password', sensitive: true, required: true },
    { key: 'ca', label: 'CA bundle', sensitive: false, multiline: true },
  ],
};

describe('org templates', () => {
  it('resolve tpl: ids to a type with the template fields', () => {
    const type = secretType('tpl:database', [database]);
    expect(type).toMatchObject({ id: 'tpl:database', name: 'Database', freeform: false });
    expect(type.fields.map((f) => f.key)).toEqual(['host', 'password', 'ca']);
    expect(isSensitive('tpl:database', 'host', [database])).toBe(false);
    expect(isSensitive('tpl:database', 'password', [database])).toBe(true);
  });

  it('enforce required fields and reject unknown ones', () => {
    const templates = [database];
    expect(validatePayload('tpl:database', { fields: { host: 'db' } }, templates)).toBe(
      'Password is required',
    );
    expect(
      validatePayload(
        'tpl:database',
        { fields: { host: 'db', password: 'x', extra: '1' } },
        templates,
      ),
    ).toMatch(/unknown field "extra"/);
    expect(
      validatePayload('tpl:database', { fields: { host: 'db', password: 'x' } }, templates),
    ).toBeNull();
  });

  it('fall back to free-form when the template is gone', () => {
    const type = secretType('tpl:database', []);
    expect(type.freeform).toBe(true);
    expect(validatePayload('tpl:database', { fields: { anything: '1' } }, [])).toBeNull();
    expect(secretType('tpl:database').freeform).toBe(true);
  });

  it('are accepted as secret type ids', () => {
    expect(secretTypeSchema.safeParse('tpl:database').success).toBe(true);
    expect(secretTypeSchema.safeParse('tpl:Bad Id').success).toBe(false);
    expect(secretTypeSchema.safeParse('login').success).toBe(true);
  });

  it('reject duplicate template ids and field keys', () => {
    expect(orgTemplatesRequest.safeParse({ templates: [database, database] }).success).toBe(false);
    const dupField = { ...database, fields: [database.fields[0]!, database.fields[0]!] };
    expect(orgTemplatesRequest.safeParse({ templates: [dupField] }).success).toBe(false);
  });
});
