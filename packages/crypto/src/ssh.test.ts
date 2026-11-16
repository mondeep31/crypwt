import { describe, expect, it } from 'vitest';
import { inspectPrivateKey, inspectPublicKey, normalizePrivateKey } from './ssh';
import * as keys from './ssh.fixtures';

const FP = {
  ed25519: 'SHA256:W37zQfZ0PHYapWmMUnBUjn4LEFpFjk2g/455tuGqN5o',
  ed25519Encrypted: 'SHA256:8uf1WSCVB0d0gVUyV8ij4efIWJjtAJP03ySNhXqDeug',
  rsa: 'SHA256:ixFhFjPHnf7RX0fWQIXljovS9mchhugXvg4Juq55ur0',
  ecdsa: 'SHA256:Qvt5Hi6qqhp+cgYS8vesOvV+Jm4s6/aQZo1xisttIGs',
};

describe('inspectPrivateKey', () => {
  it.each([
    ['openssh ed25519', keys.ed25519, 'openssh', 'ED25519', FP.ed25519],
    ['openssh ecdsa', keys.ecdsa, 'openssh', 'ECDSA P-256', FP.ecdsa],
    ['pkcs1 rsa', keys.rsaPkcs1, 'pkcs1', 'RSA 2048', FP.rsa],
    ['pkcs8 rsa', keys.rsaPkcs8, 'pkcs8', 'RSA 2048', FP.rsa],
    ['sec1 ec with explicit parameters', keys.ecdsaSec1Explicit, 'sec1', 'ECDSA P-256', FP.ecdsa],
    ['pkcs8 ec', keys.ecdsaPkcs8, 'pkcs8', 'ECDSA P-256', FP.ecdsa],
  ])('reads %s', (_name, pem, format, label, fingerprint) => {
    const info = inspectPrivateKey(pem);
    expect(info).toMatchObject({ format, label, fingerprint, encrypted: false });
    expect(info.publicKey).toMatch(/^(ssh-|ecdsa-)/);
  });

  it('derives the ed25519 public key from pkcs8', () => {
    const info = inspectPrivateKey(keys.ed25519Pkcs8);
    expect(info).toMatchObject({ format: 'pkcs8', algorithm: 'ssh-ed25519', label: 'ED25519' });
    expect(info.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
  });

  it('reports encrypted OpenSSH keys and still fingerprints them', () => {
    expect(inspectPrivateKey(keys.ed25519Encrypted)).toMatchObject({
      encrypted: true,
      fingerprint: FP.ed25519Encrypted,
    });
  });

  it('matches the fingerprint of the separate public key', () => {
    expect(inspectPublicKey(keys.rsaPublic).fingerprint).toBe(FP.rsa);
  });

  it('accepts CRLF line endings and missing trailing newline', () => {
    const crlf = keys.ed25519.trim().replace(/\n/g, '\r\n');
    expect(inspectPrivateKey(crlf).fingerprint).toBe(FP.ed25519);
    expect(normalizePrivateKey(crlf)).toBe(keys.ed25519);
  });

  it.each([
    ['a public key', keys.rsaPublic, /public key/],
    ['a PuTTY key', 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n', /puttygen/],
    ['random text', 'hello', /BEGIN/],
    ['a key without END line', keys.ed25519.slice(0, 200), /incomplete/],
    [
      'a key with mismatched END line',
      keys.ed25519.replace('END OPENSSH', 'END RSA'),
      /incomplete/,
    ],
    [
      'a truncated body',
      keys.rsaPkcs1.replace(/\n[A-Za-z0-9+/=]+\n-----END/, '\n-----END'),
      /damaged|truncated|base64/,
    ],
    [
      'an unknown label',
      '-----BEGIN DSA PARAMETERS-----\nAAAA\n-----END DSA PARAMETERS-----',
      /unsupported/,
    ],
  ])('rejects %s', (_name, text, message) => {
    expect(() => inspectPrivateKey(text)).toThrow(message);
  });
});

describe('inspectPublicKey', () => {
  it('rejects a type that does not match the blob', () => {
    const forged = keys.rsaPublic.replace(/^ssh-rsa/, 'ssh-ed25519');
    expect(() => inspectPublicKey(forged)).toThrow(/contains a ssh-rsa key/);
  });

  it('rejects garbage', () => {
    expect(() => inspectPublicKey('ssh-ed25519')).toThrow();
    expect(() => inspectPublicKey('ssh-ed25519 !!!')).toThrow(/base64/);
  });
});
