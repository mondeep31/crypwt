import { describe, expect, it } from 'vitest';
import { allTags, hasTag, normalizePayload, normalizeTags } from './secret-types';

describe('tags', () => {
  it('trims, drops empties and dedupes case-insensitively keeping the first spelling', () => {
    expect(normalizeTags(['  Prod ', 'prod', '', '   ', 'db', 'PROD', 'DB', 'staging'])).toEqual([
      'Prod',
      'db',
      'staging',
    ]);
    expect(normalizeTags(undefined)).toEqual([]);
  });

  it('is applied when a payload is normalised, and an empty list is dropped', () => {
    expect(normalizePayload('env', { fields: { A: '1' }, tags: [' a ', 'A', 'b'] })).toEqual({
      fields: { A: '1' },
      tags: ['a', 'b'],
    });
    expect(normalizePayload('env', { fields: { A: '1' }, tags: [' '] })).toEqual({
      fields: { A: '1' },
    });
  });

  it('collects every tag across secrets', () => {
    const secrets = [
      { payload: { fields: {}, tags: ['web', 'Prod'] } },
      { payload: { fields: {} } },
      { payload: { fields: {}, tags: ['prod', 'api'] } },
    ];
    expect(allTags(secrets)).toEqual(['api', 'Prod', 'web']);
    expect(hasTag(secrets[0]!.payload, 'PROD')).toBe(true);
    expect(hasTag(secrets[1]!.payload, 'prod')).toBe(false);
  });
});
