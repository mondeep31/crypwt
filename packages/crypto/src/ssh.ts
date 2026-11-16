import { ed25519 } from '@noble/curves/ed25519.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, equalBytes, utf8Decode, utf8Encode } from './bytes';

/**
 * Inspection of SSH private and public keys as pasted by a user: checks the
 * format, reports the algorithm and computes the OpenSSH `SHA256:` fingerprint.
 * Nothing here decrypts a passphrase-protected key.
 */

export class SshKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SshKeyError';
  }
}

export type PrivateKeyFormat = 'openssh' | 'pkcs8' | 'pkcs1' | 'sec1';

export interface SshKeyInfo {
  format: PrivateKeyFormat;
  /** SSH algorithm name, e.g. `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`. */
  algorithm: string;
  /** Short human label, e.g. `ED25519`, `RSA 4096`, `ECDSA P-256`. */
  label: string;
  encrypted: boolean;
  /** `SHA256:...` as printed by `ssh-keygen -l`. Null when the key is encrypted PEM. */
  fingerprint: string | null;
  /** The public key in `authorized_keys` form, when it can be derived. */
  publicKey: string | null;
}

export interface SshPublicKeyInfo {
  algorithm: string;
  label: string;
  fingerprint: string;
  comment: string;
}

const OPENSSH_MAGIC = utf8Encode('openssh-key-v1\0');

const PEM_LABELS: Record<string, PrivateKeyFormat> = {
  'OPENSSH PRIVATE KEY': 'openssh',
  'PRIVATE KEY': 'pkcs8',
  'ENCRYPTED PRIVATE KEY': 'pkcs8',
  'RSA PRIVATE KEY': 'pkcs1',
  'EC PRIVATE KEY': 'sec1',
};

/** CRLF to LF, no surrounding whitespace, exactly one trailing newline (OpenSSH needs it). */
export function normalizePrivateKey(text: string): string {
  return `${text.replace(/\r\n?/g, '\n').trim()}\n`;
}

export function inspectPrivateKey(text: string): SshKeyInfo {
  const clean = normalizePrivateKey(text);
  if (clean.trim() === '') throw new SshKeyError('the private key is empty');
  if (/^PuTTY-User-Key-File-/m.test(clean)) {
    throw new SshKeyError(
      'this is a PuTTY .ppk key; export it with puttygen (Conversions > Export OpenSSH key) first',
    );
  }
  if (looksLikePublicKey(clean)) {
    throw new SshKeyError('this is a public key; paste the private key here');
  }
  if (/-----BEGIN [A-Z0-9 ]*PUBLIC KEY-----/.test(clean)) {
    throw new SshKeyError('this is a public key; paste the private key here');
  }

  const begin = /^-----BEGIN ([A-Z0-9 ]+)-----$/m.exec(clean);
  if (!begin) {
    throw new SshKeyError('not a private key: expected a "-----BEGIN ... PRIVATE KEY-----" line');
  }
  const label = begin[1]!;
  const format = PEM_LABELS[label];
  if (!format) throw new SshKeyError(`unsupported key type "${label}"`);

  const endLine = `-----END ${label}-----`;
  const endAt = clean.indexOf(endLine, begin.index);
  if (endAt < 0) {
    throw new SshKeyError(`the key is incomplete: the "${endLine}" line is missing`);
  }
  if (clean.slice(0, begin.index).trim() || clean.slice(endAt + endLine.length).trim()) {
    throw new SshKeyError('unexpected text before or after the key');
  }

  const inner = clean.slice(begin.index + begin[0].length, endAt);
  const { headers, body } = splitPemHeaders(inner);
  const der = decodeBase64(body);
  if (der.length === 0) throw new SshKeyError('the key body is empty');

  try {
    switch (format) {
      case 'openssh':
        return inspectOpenSsh(der);
      case 'pkcs1':
      case 'sec1': {
        const encrypted = /^4,ENCRYPTED$/.test(headers['proc-type'] ?? '');
        if (encrypted) return encryptedPem(format, format === 'pkcs1' ? 'ssh-rsa' : 'ecdsa');
        return format === 'pkcs1' ? fromRsaPrivateKey(der, 'pkcs1') : fromSec1(der, null, 'sec1');
      }
      case 'pkcs8':
        if (label === 'ENCRYPTED PRIVATE KEY') return encryptedPem('pkcs8', 'unknown');
        return fromPkcs8(der);
    }
  } catch (error) {
    if (error instanceof SshKeyError) throw error;
    throw new SshKeyError('the key is damaged or truncated');
  }
}

/** Validates one `authorized_keys`-style line: `<type> <base64> [comment]`. */
export function inspectPublicKey(line: string): SshPublicKeyInfo {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2) throw new SshKeyError('expected "<type> <base64> [comment]"');
  const [type, encoded, ...comment] = parts as [string, string, ...string[]];
  let blob: Uint8Array;
  try {
    blob = decodeBase64(encoded);
  } catch {
    throw new SshKeyError('the public key is not valid base64');
  }
  let algorithm: string;
  let label: string;
  try {
    ({ algorithm, label } = describeBlob(blob));
  } catch {
    throw new SshKeyError('the public key is damaged or truncated');
  }
  if (algorithm !== type) {
    throw new SshKeyError(`the public key says "${type}" but contains a ${algorithm} key`);
  }
  return { algorithm, label, fingerprint: sshFingerprint(blob), comment: comment.join(' ') };
}

/** `SHA256:` + unpadded base64 of the SHA-256 of the public key blob, as `ssh-keygen -l` prints. */
export function sshFingerprint(blob: Uint8Array): string {
  return `SHA256:${encodeBase64(sha256(blob)).replace(/=+$/, '')}`;
}

// --- OpenSSH container -------------------------------------------------------

function inspectOpenSsh(data: Uint8Array): SshKeyInfo {
  if (!equalBytes(data.subarray(0, OPENSSH_MAGIC.length), OPENSSH_MAGIC)) {
    throw new SshKeyError('not an OpenSSH private key');
  }
  const reader = new SshReader(data.subarray(OPENSSH_MAGIC.length));
  const cipher = reader.text();
  reader.text(); // kdf name
  reader.bytes(); // kdf options
  const count = reader.uint32();
  if (count !== 1) throw new SshKeyError(`expected one key in the file, found ${count}`);
  // The public half is stored in the clear, so this works for encrypted keys too.
  const blob = reader.bytes();
  const sealed = reader.bytes();
  if (sealed.length === 0) throw new SshKeyError('the key is damaged or truncated');
  const encrypted = cipher !== 'none';
  if (!encrypted && sealed.length % 8 !== 0) {
    throw new SshKeyError('the key is damaged or truncated');
  }
  const { algorithm, label } = describeBlob(blob);
  return {
    format: 'openssh',
    algorithm,
    label,
    encrypted,
    fingerprint: sshFingerprint(blob),
    publicKey: `${algorithm} ${encodeBase64(blob)}`,
  };
}

function describeBlob(blob: Uint8Array): { algorithm: string; label: string } {
  const reader = new SshReader(blob);
  const algorithm = reader.text();
  if (algorithm === 'ssh-rsa') {
    reader.bytes(); // e
    return { algorithm, label: `RSA ${bitLength(reader.bytes())}` };
  }
  if (algorithm === 'ssh-ed25519') {
    if (reader.bytes().length !== 32) throw new SshKeyError('the key is damaged or truncated');
    return { algorithm, label: 'ED25519' };
  }
  if (algorithm.startsWith('ecdsa-sha2-')) {
    const curve = reader.text();
    reader.bytes();
    return { algorithm, label: `ECDSA ${CURVE_LABEL[curve] ?? curve}` };
  }
  if (algorithm === 'sk-ssh-ed25519@openssh.com') return { algorithm, label: 'ED25519-SK' };
  if (algorithm === 'sk-ecdsa-sha2-nistp256@openssh.com') return { algorithm, label: 'ECDSA-SK' };
  if (algorithm === 'ssh-dss') return { algorithm, label: 'DSA' };
  throw new SshKeyError(`unsupported key algorithm "${algorithm}"`);
}

const CURVE_LABEL: Record<string, string> = {
  nistp256: 'P-256',
  nistp384: 'P-384',
  nistp521: 'P-521',
};

class SshReader {
  private offset = 0;
  constructor(private readonly data: Uint8Array) {}

  uint32(): number {
    if (this.offset + 4 > this.data.length)
      throw new SshKeyError('the key is damaged or truncated');
    const view = new DataView(this.data.buffer, this.data.byteOffset + this.offset, 4);
    this.offset += 4;
    return view.getUint32(0);
  }

  bytes(): Uint8Array {
    const length = this.uint32();
    if (this.offset + length > this.data.length) {
      throw new SshKeyError('the key is damaged or truncated');
    }
    const out = this.data.subarray(this.offset, this.offset + length);
    this.offset += length;
    return out;
  }

  text(): string {
    return utf8Decode(this.bytes());
  }
}

function sshString(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === 'string' ? utf8Encode(value) : value;
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, bytes.length);
  return concatBytes(length, bytes);
}

/** A DER INTEGER body is already a valid SSH mpint once leading zero padding is minimal. */
function mpint(integer: Uint8Array): Uint8Array {
  let start = 0;
  while (start < integer.length - 1 && integer[start] === 0 && integer[start + 1]! < 0x80) start++;
  return integer.subarray(start);
}

function bitLength(integer: Uint8Array): number {
  let start = 0;
  while (start < integer.length && integer[start] === 0) start++;
  if (start === integer.length) return 0;
  return (integer.length - start - 1) * 8 + (32 - Math.clz32(integer[start]!));
}

// --- PEM / DER ---------------------------------------------------------------

function encryptedPem(format: PrivateKeyFormat, algorithm: string): SshKeyInfo {
  const label = algorithm === 'ssh-rsa' ? 'RSA' : algorithm === 'ecdsa' ? 'ECDSA' : 'encrypted';
  return { format, algorithm, label, encrypted: true, fingerprint: null, publicKey: null };
}

interface Der {
  tag: number;
  value: Uint8Array;
  next: number;
}

function readDer(data: Uint8Array, offset = 0): Der {
  const tag = data[offset];
  let length = data[offset + 1];
  if (tag === undefined || length === undefined) throw new SshKeyError('truncated');
  let cursor = offset + 2;
  if (length & 0x80) {
    const octets = length & 0x7f;
    if (octets === 0 || octets > 4) throw new SshKeyError('truncated');
    length = 0;
    for (let i = 0; i < octets; i++) {
      const byte = data[cursor++];
      if (byte === undefined) throw new SshKeyError('truncated');
      length = length * 256 + byte;
    }
  }
  if (cursor + length > data.length) throw new SshKeyError('truncated');
  return { tag, value: data.subarray(cursor, cursor + length), next: cursor + length };
}

function readSequence(data: Uint8Array): Der[] {
  const outer = readDer(data);
  if (outer.tag !== 0x30) throw new SshKeyError('truncated');
  const items: Der[] = [];
  for (let offset = 0; offset < outer.value.length;) {
    const item = readDer(outer.value, offset);
    items.push(item);
    offset = item.next;
  }
  return items;
}

const OID = {
  rsa: '2a864886f70d010101',
  ec: '2a8648ce3d0201',
  ed25519: '2b6570',
  ed448: '2b6571',
  p256: '2a8648ce3d030107',
  p384: '2b81040022',
  p521: '2b81040023',
} as const;

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function fromRsaPrivateKey(der: Uint8Array, format: PrivateKeyFormat): SshKeyInfo {
  const [, n, e] = readSequence(der);
  if (n?.tag !== 0x02 || e?.tag !== 0x02) throw new SshKeyError('truncated');
  const blob = concatBytes(
    sshString('ssh-rsa'),
    sshString(mpint(e.value)),
    sshString(mpint(n.value)),
  );
  return publicResult(format, 'ssh-rsa', `RSA ${bitLength(n.value)}`, blob);
}

const CURVES = {
  [OID.p256]: { name: 'nistp256', label: 'P-256', curve: p256 },
  [OID.p384]: { name: 'nistp384', label: 'P-384', curve: p384 },
  [OID.p521]: { name: 'nistp521', label: 'P-521', curve: p521 },
} as const;

function fromSec1(der: Uint8Array, curveOid: string | null, format: PrivateKeyFormat): SshKeyInfo {
  const items = readSequence(der);
  const privateKey = items[1];
  if (privateKey?.tag !== 0x04) throw new SshKeyError('truncated');
  let oid = curveOid;
  let point: Uint8Array | null = null;
  for (const item of items.slice(2)) {
    if (item.tag === 0xa0) {
      const params = readDer(item.value);
      // A named curve is an OID; some tools (LibreSSL) write explicit parameters instead.
      if (params.tag === 0x06) oid = hex(params.value);
    }
    if (item.tag === 0xa1) point = readDer(item.value).value.subarray(1); // skip unused-bits byte
  }
  // Explicit parameters: the uncompressed point (or scalar) size identifies the NIST curve.
  oid ??= curveBySize(point?.length ?? 0, privateKey.value.length);
  const curve = oid ? CURVES[oid as keyof typeof CURVES] : undefined;
  if (!curve) throw new SshKeyError('unsupported elliptic curve');
  point ??= curve.curve.getPublicKey(privateKey.value, false);
  const algorithm = `ecdsa-sha2-${curve.name}`;
  const blob = concatBytes(sshString(algorithm), sshString(curve.name), sshString(point));
  return publicResult(format, algorithm, `ECDSA ${curve.label}`, blob);
}

function curveBySize(pointLength: number, scalarLength: number): string | null {
  if (pointLength === 65 || (!pointLength && scalarLength === 32)) return OID.p256;
  if (pointLength === 97 || (!pointLength && scalarLength === 48)) return OID.p384;
  if (pointLength === 133 || (!pointLength && scalarLength === 66)) return OID.p521;
  return null;
}

function fromPkcs8(der: Uint8Array): SshKeyInfo {
  const [, algorithmId, privateKey] = readSequence(der);
  if (algorithmId?.tag !== 0x30 || privateKey?.tag !== 0x04) throw new SshKeyError('truncated');
  const algorithmOid = readDer(algorithmId.value);
  const oid = hex(algorithmOid.value);
  if (oid === OID.rsa) return fromRsaPrivateKey(privateKey.value, 'pkcs8');
  if (oid === OID.ec) {
    const params = readDer(algorithmId.value, algorithmOid.next);
    return fromSec1(privateKey.value, params.tag === 0x06 ? hex(params.value) : null, 'pkcs8');
  }
  if (oid === OID.ed25519) {
    const seed = readDer(privateKey.value).value;
    if (seed.length !== 32) throw new SshKeyError('truncated');
    const blob = concatBytes(sshString('ssh-ed25519'), sshString(ed25519.getPublicKey(seed)));
    return publicResult('pkcs8', 'ssh-ed25519', 'ED25519', blob);
  }
  if (oid === OID.ed448) throw new SshKeyError('Ed448 keys are not supported by OpenSSH');
  throw new SshKeyError('unsupported key algorithm');
}

function publicResult(
  format: PrivateKeyFormat,
  algorithm: string,
  label: string,
  blob: Uint8Array,
): SshKeyInfo {
  return {
    format,
    algorithm,
    label,
    encrypted: false,
    fingerprint: sshFingerprint(blob),
    publicKey: `${algorithm} ${encodeBase64(blob)}`,
  };
}

// --- text helpers ------------------------------------------------------------

function looksLikePublicKey(text: string): boolean {
  return /^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+@openssh\.com) AAAA/.test(text.trim());
}

function splitPemHeaders(inner: string): { headers: Record<string, string>; body: string } {
  const headers: Record<string, string> = {};
  const lines = inner.split('\n');
  const body: string[] = [];
  for (const line of lines) {
    const header = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
    if (header && body.length === 0) headers[header[1]!.toLowerCase()] = header[2]!.trim();
    else body.push(line);
  }
  return { headers, body: body.join('') };
}

function decodeBase64(text: string): Uint8Array {
  const clean = text.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) {
    throw new SshKeyError('the key body is not valid base64');
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}
