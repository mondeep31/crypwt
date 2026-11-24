import { describe, expect, it } from 'vitest';
import { isNewer } from './version';

describe('isNewer', () => {
  it('compares each part as a number', () => {
    expect(isNewer('0.1.10', '0.1.9')).toBe(true);
    expect(isNewer('0.2.0', '0.1.99')).toBe(true);
    expect(isNewer('1.0.0', '0.9.9')).toBe(true);
  });

  it('is false for the same or an older version', () => {
    expect(isNewer('0.1.45', '0.1.45')).toBe(false);
    expect(isNewer('0.1.44', '0.1.45')).toBe(false);
  });

  it('treats a dev build as its base version', () => {
    expect(isNewer('0.1.1', '0.1.0-dev')).toBe(true);
  });
});
