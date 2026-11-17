import type { PasskeyAssertionJSON, PasskeyRegistrationJSON } from '@crypwt/shared';
import { fromBase64Url, toBase64Url } from '@crypwt/crypto';
import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { badRequest, unauthorized } from './http';

/**
 * WebAuthn signature and ceremony checks. The library is used only here, so the rest of
 * the API deals in plain values: base64url ids and keys, and our own error codes.
 */

export interface RelyingParty {
  /** The dashboard's origin, which the browser writes into every response. */
  origin: string;
  /** Passkeys are scoped to this host name. */
  rpId: string;
}

export function relyingParty(webOrigin: string): RelyingParty {
  return { origin: webOrigin, rpId: new URL(webOrigin).hostname };
}

export interface VerifiedRegistration {
  credentialId: string;
  publicKey: string;
  signCount: number;
  transports: string[];
  backedUp: boolean;
}

export async function verifyRegistration(
  rp: RelyingParty,
  expectedChallenge: string,
  credential: PasskeyRegistrationJSON,
): Promise<VerifiedRegistration> {
  let result;
  try {
    result = await verifyRegistrationResponse({
      response: credential as RegistrationResponseJSON,
      expectedChallenge,
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpId,
      // The device must have checked the person (Touch ID, PIN), not just a tap.
      requireUserVerification: true,
    });
  } catch (error) {
    throw badRequest(`passkey rejected: ${(error as Error).message}`, 'passkey_invalid');
  }
  if (!result.verified || !result.registrationInfo) {
    throw badRequest('passkey rejected', 'passkey_invalid');
  }
  const { credential: created, credentialBackedUp } = result.registrationInfo;
  return {
    credentialId: created.id,
    publicKey: toBase64Url(created.publicKey),
    signCount: created.counter,
    transports: created.transports ?? credential.response.transports ?? [],
    backedUp: credentialBackedUp,
  };
}

export interface StoredPasskey {
  credentialId: string;
  publicKey: string;
  signCount: number;
  transports: string[];
}

/** Checks a passkey's signature over the challenge. Returns the new signature counter. */
export async function verifyAssertion(
  rp: RelyingParty,
  expectedChallenge: string,
  credential: PasskeyAssertionJSON,
  stored: StoredPasskey,
): Promise<{ signCount: number; backedUp: boolean }> {
  let result;
  try {
    result = await verifyAuthenticationResponse({
      response: credential as AuthenticationResponseJSON,
      expectedChallenge,
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpId,
      requireUserVerification: true,
      credential: {
        id: stored.credentialId,
        publicKey: fromBase64Url(stored.publicKey) as Uint8Array<ArrayBuffer>,
        counter: stored.signCount,
        transports: stored.transports as AuthenticatorTransport[],
      },
    });
  } catch {
    throw unauthorized('passkey was not accepted', 'passkey_invalid');
  }
  if (!result.verified) throw unauthorized('passkey was not accepted', 'passkey_invalid');
  return {
    signCount: result.authenticationInfo.newCounter,
    backedUp: result.authenticationInfo.credentialBackedUp,
  };
}
