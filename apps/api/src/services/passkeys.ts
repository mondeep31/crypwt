import { fromBase64Url, randomBytes, toBase64Url, utf8Decode, utf8Encode } from '@crypwt/crypto';
import type {
  AddPasskeyRequest,
  PasskeyAssertionJSON,
  PasskeyAssertionOptions,
  PasskeyInfo,
  PasskeyRegistrationOptions,
} from '@crypwt/shared';
import { and, count, desc, eq, gt, isNull, lt } from 'drizzle-orm';
import type { Actor, Deps, UserRow } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { conflict, notFound, unauthorized } from '../lib/http';
import { relyingParty, verifyAssertion, verifyRegistration } from '../lib/webauthn';

const CHALLENGE_TTL_MS = 5 * 60_000;
/** How long the browser waits for the person to touch the authenticator. */
const CEREMONY_TIMEOUT_MS = 2 * 60_000;
export const MAX_PASSKEYS = 20;

type Purpose = 'register' | 'login' | 'unlock';
type PasskeyRow = typeof schema.passkeys.$inferSelect;

/** The WebAuthn user handle: the account id, so a discoverable login can be checked against it. */
const userHandle = (userId: string) => toBase64Url(utf8Encode(userId));

function toInfo(row: PasskeyRow): PasskeyInfo {
  return {
    id: row.id,
    name: row.name,
    backedUp: row.backedUp,
    createdAt: row.createdAt.toISOString(),
    lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
  };
}

async function issueChallenge(db: Db | Tx, purpose: Purpose, userId: string | null) {
  await db.delete(schema.authChallenges).where(lt(schema.authChallenges.expiresAt, new Date()));
  const challenge = toBase64Url(randomBytes(32));
  const [row] = await db
    .insert(schema.authChallenges)
    .values({ purpose, userId, challenge, expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS) })
    .returning({ id: schema.authChallenges.id });
  return { challengeId: row!.id, challenge };
}

/** Takes a challenge for good: each one answers exactly one passkey response. */
async function takeChallenge(
  db: Db | Tx,
  challengeId: string,
  purpose: Purpose,
  userId: string | null,
): Promise<string> {
  const [row] = await db
    .delete(schema.authChallenges)
    .where(
      and(
        eq(schema.authChallenges.id, challengeId),
        eq(schema.authChallenges.purpose, purpose),
        userId ? eq(schema.authChallenges.userId, userId) : isNull(schema.authChallenges.userId),
        gt(schema.authChallenges.expiresAt, new Date()),
      ),
    )
    .returning({ challenge: schema.authChallenges.challenge });
  if (!row) throw unauthorized('the passkey request expired, try again', 'challenge_expired');
  return row.challenge;
}

const descriptors = (rows: Pick<PasskeyRow, 'credentialId' | 'transports'>[]) =>
  rows.map((row) => ({ id: row.credentialId, transports: row.transports }));

export async function listPasskeys(db: Db | Tx, userId: string): Promise<PasskeyInfo[]> {
  const rows = await db
    .select()
    .from(schema.passkeys)
    .where(eq(schema.passkeys.userId, userId))
    .orderBy(desc(schema.passkeys.createdAt));
  return rows.map(toInfo);
}

export async function registrationOptions(
  deps: Deps,
  user: UserRow,
): Promise<PasskeyRegistrationOptions> {
  const existing = await deps.db
    .select({ credentialId: schema.passkeys.credentialId, transports: schema.passkeys.transports })
    .from(schema.passkeys)
    .where(eq(schema.passkeys.userId, user.id));
  if (existing.length >= MAX_PASSKEYS) {
    throw conflict(`at most ${MAX_PASSKEYS} passkeys, remove one first`, 'passkey_limit');
  }
  const rp = relyingParty(deps.config.webOrigin);
  return {
    ...(await issueChallenge(deps.db, 'register', user.id)),
    rpId: rp.rpId,
    rpName: 'crypwt',
    user: { id: userHandle(user.id), name: user.email, displayName: user.email },
    excludeCredentials: descriptors(existing),
    timeoutMs: CEREMONY_TIMEOUT_MS,
  };
}

/**
 * Stores a new passkey. The caller has re-checked the master password; the browser has
 * already wrapped the account key under the passkey's PRF output, which never reaches us.
 */
export async function addPasskey(
  deps: Deps,
  actor: Actor,
  body: Pick<AddPasskeyRequest, 'challengeId' | 'name' | 'credential' | 'wrappedAccountKey'>,
): Promise<PasskeyInfo> {
  const { db } = deps;
  const challenge = await takeChallenge(db, body.challengeId, 'register', actor.user.id);
  const verified = await verifyRegistration(
    relyingParty(deps.config.webOrigin),
    challenge,
    body.credential,
  );
  return db.transaction(async (tx) => {
    // Serialises additions for this account, so the limit holds under concurrent requests.
    await tx
      .select({ id: schema.users.id })
      .from(schema.users)
      .where(eq(schema.users.id, actor.user.id))
      .for('update');
    const [held] = await tx
      .select({ n: count() })
      .from(schema.passkeys)
      .where(eq(schema.passkeys.userId, actor.user.id));
    if ((held?.n ?? 0) >= MAX_PASSKEYS) {
      throw conflict(`at most ${MAX_PASSKEYS} passkeys, remove one first`, 'passkey_limit');
    }
    const [row] = await tx
      .insert(schema.passkeys)
      .values({
        userId: actor.user.id,
        credentialId: verified.credentialId,
        publicKey: verified.publicKey,
        signCount: verified.signCount,
        transports: verified.transports,
        backedUp: verified.backedUp,
        name: body.name,
        wrappedAccountKey: body.wrappedAccountKey,
      })
      .onConflictDoNothing()
      .returning();
    if (!row) throw conflict('this passkey is already registered', 'passkey_exists');
    await audit(tx, actor, { action: 'passkey.add', target: body.name });
    return toInfo(row);
  });
}

export async function removePasskey(deps: Deps, actor: Actor, passkeyId: string): Promise<void> {
  const [removed] = await deps.db
    .delete(schema.passkeys)
    .where(and(eq(schema.passkeys.id, passkeyId), eq(schema.passkeys.userId, actor.user.id)))
    .returning({ name: schema.passkeys.name });
  if (!removed) throw notFound('passkey not found');
  await audit(deps.db, actor, { action: 'passkey.remove', target: removed.name });
}

/**
 * Options to use a passkey. With a user (unlocking a signed-in session) only their passkeys
 * are offered; without one (logging in) the person picks any passkey for this site.
 */
export async function assertionOptions(
  deps: Deps,
  userId: string | null,
): Promise<PasskeyAssertionOptions> {
  let allow: ReturnType<typeof descriptors> = [];
  if (userId) {
    const rows = await deps.db
      .select({
        credentialId: schema.passkeys.credentialId,
        transports: schema.passkeys.transports,
      })
      .from(schema.passkeys)
      .where(eq(schema.passkeys.userId, userId));
    if (rows.length === 0) throw notFound('this account has no passkeys');
    allow = descriptors(rows);
  }
  return {
    ...(await issueChallenge(deps.db, userId ? 'unlock' : 'login', userId)),
    rpId: relyingParty(deps.config.webOrigin).rpId,
    allowCredentials: allow,
    timeoutMs: CEREMONY_TIMEOUT_MS,
  };
}

/**
 * Checks a passkey response and returns the passkey with its owner. `userId` is set when
 * a signed-in session is unlocking; then the passkey must be one of theirs.
 */
export async function verifyPasskeyUse(
  deps: Deps,
  challengeId: string,
  credential: PasskeyAssertionJSON,
  userId: string | null,
): Promise<{ passkey: PasskeyRow; user: UserRow }> {
  const { db } = deps;
  const challenge = await takeChallenge(db, challengeId, userId ? 'unlock' : 'login', userId);
  const [found] = await db
    .select({ passkey: schema.passkeys, user: schema.users })
    .from(schema.passkeys)
    .innerJoin(schema.users, eq(schema.users.id, schema.passkeys.userId))
    .where(eq(schema.passkeys.credentialId, credential.id))
    .limit(1);
  const rejected = () => unauthorized('passkey was not accepted', 'passkey_invalid');
  if (!found || (userId && found.passkey.userId !== userId)) throw rejected();
  // A discoverable passkey also says whose it is; it must agree with our record.
  const handle = credential.response.userHandle;
  if (handle && utf8Decode(fromBase64Url(handle)) !== found.passkey.userId) throw rejected();

  const { signCount, backedUp } = await verifyAssertion(
    relyingParty(deps.config.webOrigin),
    challenge,
    credential,
    found.passkey,
  );
  const [updated] = await db
    .update(schema.passkeys)
    .set({ signCount, backedUp, lastUsedAt: new Date() })
    .where(eq(schema.passkeys.id, found.passkey.id))
    .returning();
  return { passkey: updated!, user: found.user as UserRow };
}
