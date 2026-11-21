import { describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  createAccount,
  decrypt,
  decryptAttachment,
  decryptAttachmentMeta,
  decryptSecret,
  DecryptionError,
  derivePasswordKeys,
  deriveRecoveryKeys,
  encrypt,
  encryptAttachment,
  encryptAttachmentMeta,
  encryptSecret,
  enrollPassword,
  fingerprint,
  fromBase64Url,
  generateKeyPair,
  generateProjectKey,
  newAttachmentKey,
  parseTotp,
  randomBytes,
  seal,
  toBase64Url,
  totp,
  unseal,
  unwrapAccountKey,
  unwrapAttachmentKey,
  unwrapAccountKeyWithRecovery,
  unwrapPrivateKey,
  unwrapProjectKey,
  utf8Encode,
  verifyTotp,
  wrapAttachmentKey,
  wrapProjectKey,
  type KdfParams,
} from './index';

// Floor values keep the suite fast; production uses DEFAULT_KDF_PARAMS.
const FAST: KdfParams = {
  algorithm: 'argon2id',
  memoryKiB: 19 * 1024,
  iterations: 2,
  parallelism: 1,
};

function tamper(envelope: string): string {
  const body = fromBase64Url(envelope.slice(3));
  body[body.length - 1]! ^= 1;
  return `v1.${toBase64Url(body)}`;
}

describe('encoding', () => {
  it('round-trips base64url and base32', () => {
    for (const length of [0, 1, 2, 3, 31, 32, 33, 100_000]) {
      const bytes = randomBytes(Math.min(length, 65_536));
      expect(fromBase64Url(toBase64Url(bytes))).toEqual(bytes);
      expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
    }
  });

  it('rejects non-base64url input', () => {
    expect(() => fromBase64Url('a+b/')).toThrow();
  });
});

describe('aead', () => {
  const key = randomBytes(32);
  const message = utf8Encode('correct horse battery staple');

  it('round-trips', () => {
    expect(decrypt(key, encrypt(key, message, 'ctx'), 'ctx')).toEqual(message);
  });

  it('uses a fresh nonce every time', () => {
    expect(encrypt(key, message, 'ctx')).not.toEqual(encrypt(key, message, 'ctx'));
  });

  it('rejects a modified ciphertext', () => {
    expect(() => decrypt(key, tamper(encrypt(key, message, 'ctx')), 'ctx')).toThrow(
      DecryptionError,
    );
  });

  it('rejects the wrong key', () => {
    expect(() => decrypt(randomBytes(32), encrypt(key, message, 'ctx'), 'ctx')).toThrow(
      DecryptionError,
    );
  });

  it('rejects a different context', () => {
    expect(() => decrypt(key, encrypt(key, message, 'ctx'), 'other')).toThrow(DecryptionError);
  });

  it('rejects unknown versions and short input', () => {
    expect(() => decrypt(key, 'v2.AAAA', 'ctx')).toThrow(DecryptionError);
    expect(() => decrypt(key, 'v1.AAAA', 'ctx')).toThrow(DecryptionError);
    expect(() => decrypt(key, 'garbage', 'ctx')).toThrow(DecryptionError);
  });

  it('requires a 32-byte key', () => {
    expect(() => encrypt(randomBytes(16), message, 'ctx')).toThrow();
  });
});

describe('sealed box', () => {
  const alice = generateKeyPair();
  const bob = generateKeyPair();
  const message = randomBytes(32);

  it('round-trips to the recipient', () => {
    expect(unseal(alice.privateKey, seal(alice.publicKey, message, 'ctx'), 'ctx')).toEqual(message);
  });

  it('cannot be opened by anyone else', () => {
    expect(() => unseal(bob.privateKey, seal(alice.publicKey, message, 'ctx'), 'ctx')).toThrow(
      DecryptionError,
    );
  });

  it('rejects tampering and context changes', () => {
    const sealed = seal(alice.publicKey, message, 'ctx');
    expect(() => unseal(alice.privateKey, tamper(sealed), 'ctx')).toThrow(DecryptionError);
    expect(() => unseal(alice.privateKey, sealed, 'other')).toThrow(DecryptionError);
  });

  it('produces a stable fingerprint', () => {
    expect(fingerprint(alice.publicKey)).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
    expect(fingerprint(alice.publicKey)).toEqual(fingerprint(alice.publicKey));
    expect(fingerprint(alice.publicKey)).not.toEqual(fingerprint(bob.publicKey));
  });
});

describe('key derivation', () => {
  it('is deterministic and separates the auth key from the KEK', async () => {
    const salt = toBase64Url(randomBytes(16));
    const a = await derivePasswordKeys('hunter2hunter2', salt, FAST);
    const b = await derivePasswordKeys('hunter2hunter2', salt, FAST);
    expect(a.authKey).toEqual(b.authKey);
    expect(a.kek).toEqual(b.kek);
    expect(a.authKey).not.toEqual(toBase64Url(a.kek));
    const other = await derivePasswordKeys('hunter2hunter3', salt, FAST);
    expect(other.authKey).not.toEqual(a.authKey);
  });

  it('refuses downgraded parameters', async () => {
    const salt = toBase64Url(randomBytes(16));
    await expect(derivePasswordKeys('pw', salt, { ...FAST, memoryKiB: 1024 })).rejects.toThrow();
    await expect(derivePasswordKeys('pw', salt, { ...FAST, iterations: 1 })).rejects.toThrow();
  });
});

describe('account lifecycle', () => {
  it('unlocks with the password, and with the recovery key', async () => {
    const account = await createAccount('a long master password', FAST);

    const { kek, authKey } = await derivePasswordKeys(
      'a long master password',
      account.kdfSalt,
      account.kdfParams,
    );
    expect(authKey).toEqual(account.authKey);
    const accountKey = unwrapAccountKey(kek, account.wrappedAccountKey);
    expect(accountKey).toEqual(account.accountKey);
    expect(unwrapPrivateKey(accountKey, account.wrappedPrivateKey)).toEqual(account.privateKey);

    const recovery = deriveRecoveryKeys(account.recoveryKey);
    expect(recovery.recoveryAuthKey).toEqual(account.recoveryAuthKey);
    expect(
      unwrapAccountKeyWithRecovery(recovery.recoveryKek, account.recoveryWrappedAccountKey),
    ).toEqual(account.accountKey);
  });

  it('fails with the wrong password', async () => {
    const account = await createAccount('a long master password', FAST);
    const { kek } = await derivePasswordKeys(
      'not the password',
      account.kdfSalt,
      account.kdfParams,
    );
    expect(() => unwrapAccountKey(kek, account.wrappedAccountKey)).toThrow(DecryptionError);
  });

  it('keeps the same account key across a password change', async () => {
    const account = await createAccount('old password value', FAST);
    const next = await enrollPassword(account.accountKey, 'new password value', FAST);
    const { kek } = await derivePasswordKeys('new password value', next.kdfSalt, next.kdfParams);
    expect(unwrapAccountKey(kek, next.wrappedAccountKey)).toEqual(account.accountKey);
    expect(next.authKey).not.toEqual(account.authKey);
  });
});

describe('projects and secrets', () => {
  const member = generateKeyPair();
  const projectId = '2f1c9a60-0000-4000-8000-000000000001';
  const secretId = '2f1c9a60-0000-4000-8000-000000000002';

  it('shares a project key with a member', () => {
    const projectKey = generateProjectKey();
    const wrapped = wrapProjectKey(toBase64Url(member.publicKey), projectKey, projectId, 1);
    expect(unwrapProjectKey(member.privateKey, wrapped, projectId, 1)).toEqual(projectKey);
    expect(() => unwrapProjectKey(member.privateKey, wrapped, projectId, 2)).toThrow(
      DecryptionError,
    );
    expect(() => unwrapProjectKey(member.privateKey, wrapped, secretId, 1)).toThrow(
      DecryptionError,
    );
  });

  it('binds a secret to its project, id and version', () => {
    const projectKey = generateProjectKey();
    const at = { projectId, secretId, version: 1 };
    const payload = { fields: { username: 'root', password: 'p@ss' } };
    const ciphertext = encryptSecret(projectKey, at, payload);
    expect(ciphertext).not.toContain('p@ss');
    expect(decryptSecret(projectKey, at, ciphertext)).toEqual(payload);
    expect(() => decryptSecret(projectKey, { ...at, version: 2 }, ciphertext)).toThrow(
      DecryptionError,
    );
    expect(() => decryptSecret(projectKey, { ...at, secretId: projectId }, ciphertext)).toThrow(
      DecryptionError,
    );
    expect(() => decryptSecret(generateProjectKey(), at, ciphertext)).toThrow(DecryptionError);
  });
});

describe('attachments', () => {
  const projectId = '2f1c9a60-0000-4000-8000-000000000001';
  const secretId = '2f1c9a60-0000-4000-8000-000000000002';
  const attachmentId = '2f1c9a60-0000-4000-8000-000000000003';
  const at = { projectId, secretId, attachmentId };

  it('wraps a data key bound to project, attachment and key version', () => {
    const projectKey = generateProjectKey();
    const dataKey = newAttachmentKey();
    const keyAt = { projectId, attachmentId, keyVersion: 1 };
    const wrapped = wrapAttachmentKey(projectKey, keyAt, dataKey);
    expect(unwrapAttachmentKey(projectKey, keyAt, wrapped)).toEqual(dataKey);
    expect(() => unwrapAttachmentKey(projectKey, { ...keyAt, keyVersion: 2 }, wrapped)).toThrow(
      DecryptionError,
    );
    expect(() =>
      unwrapAttachmentKey(projectKey, { ...keyAt, attachmentId: secretId }, wrapped),
    ).toThrow(DecryptionError);
    expect(() => unwrapAttachmentKey(generateProjectKey(), keyAt, wrapped)).toThrow(
      DecryptionError,
    );
  });

  it('binds file bytes and meta to their project, secret and id', () => {
    const dataKey = newAttachmentKey();
    const bytes = new Uint8Array([0, 1, 2, 250, 255, 7]);
    const ciphertext = encryptAttachment(dataKey, at, bytes);
    expect(decryptAttachment(dataKey, at, ciphertext)).toEqual(bytes);
    for (const other of [
      { ...at, projectId: secretId },
      { ...at, secretId: projectId },
      { ...at, attachmentId: secretId },
    ]) {
      expect(() => decryptAttachment(dataKey, other, ciphertext)).toThrow(DecryptionError);
    }
    expect(() => decryptAttachment(newAttachmentKey(), at, ciphertext)).toThrow(DecryptionError);

    const meta = encryptAttachmentMeta(dataKey, at, { name: 'id_rsa.pem', type: 'text/plain' });
    expect(meta).not.toContain('id_rsa');
    expect(decryptAttachmentMeta(dataKey, at, meta)).toEqual({
      name: 'id_rsa.pem',
      type: 'text/plain',
    });
    // Meta and bytes use distinct contexts, so one cannot stand in for the other.
    expect(() => decryptAttachment(dataKey, at, meta)).toThrow(DecryptionError);
    expect(() => decryptAttachmentMeta(dataKey, at, ciphertext)).toThrow(DecryptionError);
  });
});

describe('totp', () => {
  // RFC 6238 appendix B.
  const vectors = [
    ['SHA1', '12345678901234567890', 59, '94287082'],
    ['SHA1', '12345678901234567890', 1111111109, '07081804'],
    ['SHA1', '12345678901234567890', 20000000000, '65353130'],
    ['SHA256', '12345678901234567890123456789012', 59, '46119246'],
    ['SHA256', '12345678901234567890123456789012', 1234567890, '91819424'],
    ['SHA512', '1234567890123456789012345678901234567890123456789012345678901234', 59, '90693936'],
    [
      'SHA512',
      '1234567890123456789012345678901234567890123456789012345678901234',
      2000000000,
      '38618901',
    ],
  ] as const;

  it.each(vectors)('%s at t=%i', (algorithm, secret, seconds, expected) => {
    expect(
      totp({ secret: utf8Encode(secret), algorithm, digits: 8, period: 30 }, seconds * 1000),
    ).toEqual(expected);
  });

  it('parses otpauth URIs and bare secrets', () => {
    const config = parseTotp(
      'otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30',
    );
    expect(config).toMatchObject({
      issuer: 'Example',
      account: 'alice@example.com',
      digits: 6,
      period: 30,
    });
    expect(parseTotp('jbsw y3dp ehpk 3pxp').secret).toEqual(config.secret);
    expect(() => parseTotp('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP')).toThrow();
  });

  it('verifies within the window and reports the counter', () => {
    const config = parseTotp('JBSWY3DPEHPK3PXP');
    const now = 1_700_000_000_000;
    expect(verifyTotp(config, totp(config, now), now)).toEqual(Math.floor(now / 30_000));
    expect(verifyTotp(config, totp(config, now - 30_000), now)).toEqual(
      Math.floor(now / 30_000) - 1,
    );
    expect(verifyTotp(config, totp(config, now - 120_000), now)).toBeNull();
    expect(verifyTotp(config, 'abcdef', now)).toBeNull();
  });
});
