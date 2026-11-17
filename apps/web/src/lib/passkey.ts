'use client';

import { fromBase64Url, PASSKEY_PRF_SALT, randomBytes, toBase64Url } from '@crypwt/crypto';
import { useEffect, useRef, useState } from 'react';
import type {
  PasskeyAssertionJSON,
  PasskeyAssertionOptions,
  PasskeyDescriptor,
  PasskeyRegistrationJSON,
  PasskeyRegistrationOptions,
} from '@crypwt/shared';

/**
 * Browser side of passkeys. A passkey both signs in and, through the WebAuthn PRF
 * extension, yields a secret that only the authenticator can produce. That secret unlocks
 * the vault here in the browser and is never sent anywhere.
 */

export class PasskeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PasskeyError';
  }
}

/** Shown when a passkey works for login but cannot provide the secret that unlocks the vault. */
const NO_PRF =
  'This passkey cannot unlock crypwt: its provider does not support the PRF extension. ' +
  'Try iCloud Keychain (Touch ID) or Google Password Manager in an up-to-date browser, or a security key.';

/** Whether this browser can create passkeys at all, and whether it says it supports PRF. */
export async function passkeySupport(): Promise<'supported' | 'unsupported' | 'unknown'> {
  if (typeof window === 'undefined' || !window.PublicKeyCredential) return 'unsupported';
  const api = window.PublicKeyCredential as unknown as {
    getClientCapabilities?: () => Promise<Record<string, boolean | undefined>>;
  };
  try {
    const capabilities = await api.getClientCapabilities?.();
    if (capabilities?.['extension:prf'] === false) return 'unsupported';
    if (capabilities?.['extension:prf'] === true) return 'supported';
  } catch {
    // Older browsers: find out when the passkey is created.
  }
  return 'unknown';
}

const PRF_INPUT = { prf: { eval: { first: PASSKEY_PRF_SALT } } };

function prfOutput(credential: PublicKeyCredential): Uint8Array | null {
  const results = credential.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } };
  };
  const first = results.prf?.results?.first;
  if (!first) return null;
  return ArrayBuffer.isView(first)
    ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength).slice()
    : new Uint8Array(first);
}

const prfEnabled = (credential: PublicKeyCredential) =>
  (credential.getClientExtensionResults() as { prf?: { enabled?: boolean } }).prf?.enabled;

const b64 = (buffer: ArrayBuffer) => toBase64Url(new Uint8Array(buffer));
const bytes = (value: string) => fromBase64Url(value) as Uint8Array<ArrayBuffer>;

const toDescriptors = (list: PasskeyDescriptor[]): PublicKeyCredentialDescriptor[] =>
  list.map((d) => ({
    type: 'public-key',
    id: bytes(d.id),
    transports: d.transports as AuthenticatorTransport[],
  }));

function friendly(error: unknown): Error {
  if (error instanceof PasskeyError) return error;
  if (error instanceof DOMException) {
    if (error.name === 'NotAllowedError') {
      return new PasskeyError('The passkey request was cancelled or timed out.');
    }
    if (error.name === 'InvalidStateError') {
      return new PasskeyError('This device already has a passkey for your account.');
    }
    if (error.name === 'SecurityError') {
      return new PasskeyError('Passkeys are not allowed on this address.');
    }
  }
  return error instanceof Error ? error : new PasskeyError('The passkey request failed.');
}

/** Asks for an existing passkey, returning its signed response and its PRF output. */
async function assert(
  challenge: Uint8Array,
  rpId: string,
  allow: PublicKeyCredentialDescriptor[],
  timeout: number,
): Promise<PublicKeyCredential> {
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: challenge as Uint8Array<ArrayBuffer>,
      rpId,
      allowCredentials: allow,
      userVerification: 'required',
      timeout,
      extensions: PRF_INPUT as AuthenticationExtensionsClientInputs,
    },
  });
  if (!credential) throw new PasskeyError('No passkey was chosen.');
  return credential as PublicKeyCredential;
}

/**
 * Creates a passkey and reads its PRF output. Some authenticators only report PRF support
 * at creation, so they are asked once more to produce the output.
 */
export async function createPasskey(
  options: PasskeyRegistrationOptions,
): Promise<{ credential: PasskeyRegistrationJSON; prf: Uint8Array }> {
  try {
    const created = (await navigator.credentials.create({
      publicKey: {
        challenge: bytes(options.challenge),
        rp: { id: options.rpId, name: options.rpName },
        user: {
          id: bytes(options.user.id),
          name: options.user.name,
          displayName: options.user.displayName,
        },
        // Ed25519, P-256, then RSA (Windows Hello).
        pubKeyCredParams: [
          { type: 'public-key', alg: -8 },
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: {
          // A discoverable passkey lets the login page work without an email.
          residentKey: 'required',
          requireResidentKey: true,
          userVerification: 'required',
        },
        excludeCredentials: toDescriptors(options.excludeCredentials),
        attestation: 'none',
        timeout: options.timeoutMs,
        extensions: PRF_INPUT as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!created) throw new PasskeyError('No passkey was created.');

    let prf = prfOutput(created);
    if (!prf && prfEnabled(created) !== false) {
      const again = await assert(
        randomBytes(32),
        options.rpId,
        [{ type: 'public-key', id: created.rawId }],
        options.timeoutMs,
      );
      prf = prfOutput(again);
    }
    if (!prf) throw new PasskeyError(NO_PRF);

    const response = created.response as AuthenticatorAttestationResponse;
    return {
      credential: {
        id: created.id,
        rawId: b64(created.rawId),
        type: 'public-key',
        response: {
          clientDataJSON: b64(response.clientDataJSON),
          attestationObject: b64(response.attestationObject),
          transports: response.getTransports?.() ?? [],
        },
        authenticatorAttachment:
          (created.authenticatorAttachment as 'platform' | 'cross-platform' | null) ?? undefined,
        // Never forward extension results: they hold the PRF output.
        clientExtensionResults: {},
      },
      prf,
    };
  } catch (error) {
    throw friendly(error);
  }
}

/** Uses a passkey: returns the signed response for the server and the PRF output for us. */
export async function getPasskey(
  options: PasskeyAssertionOptions,
): Promise<{ credential: PasskeyAssertionJSON; prf: Uint8Array }> {
  try {
    const used = await assert(
      bytes(options.challenge),
      options.rpId,
      toDescriptors(options.allowCredentials),
      options.timeoutMs,
    );
    const prf = prfOutput(used);
    if (!prf) throw new PasskeyError(NO_PRF);
    const response = used.response as AuthenticatorAssertionResponse;
    return {
      credential: {
        id: used.id,
        rawId: b64(used.rawId),
        type: 'public-key',
        response: {
          clientDataJSON: b64(response.clientDataJSON),
          authenticatorData: b64(response.authenticatorData),
          signature: b64(response.signature),
          userHandle: response.userHandle ? b64(response.userHandle) : undefined,
        },
        authenticatorAttachment:
          (used.authenticatorAttachment as 'platform' | 'cross-platform' | null) ?? undefined,
        // Never forward extension results: they hold the PRF output.
        clientExtensionResults: {},
      },
      prf,
    };
  } catch (error) {
    throw friendly(error);
  }
}

/** A default name for a new passkey, from the device it is created on. */
export function suggestedPasskeyName(): string {
  if (typeof navigator === 'undefined') return 'Passkey';
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua)) return 'iPad';
  if (/Macintosh/.test(ua)) return 'Mac';
  if (/Android/.test(ua)) return 'Android';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Linux/.test(ua)) return 'Linux';
  return 'Passkey';
}

const isMac = () =>
  typeof navigator !== 'undefined' &&
  /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);

/**
 * ⌘K (Ctrl+K elsewhere) runs the passkey button's action, even while typing in a field.
 * Returns the label to show on the button; empty until mounted, so server and client render alike.
 */
export function usePasskeyShortcut(enabled: boolean, action: () => void): string {
  const latest = useRef(action);
  const [label, setLabel] = useState('');
  useEffect(() => {
    latest.current = action;
  });
  useEffect(() => {
    setLabel(isMac() ? '⌘K' : 'Ctrl K');
  }, []);
  useEffect(() => {
    if (!enabled) return;
    const onKey = (event: KeyboardEvent) => {
      const modifier = isMac() ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
      if (!modifier || event.altKey || event.shiftKey || event.repeat) return;
      if (event.key.toLowerCase() !== 'k') return;
      event.preventDefault();
      latest.current();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [enabled]);
  return label;
}
