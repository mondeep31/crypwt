import { parseTotp, verifyTotp } from '@crypwt/crypto';
import { and, eq, isNull } from 'drizzle-orm';
import type { Deps, UserRow } from '../context';
import { schema } from '../db';
import { hashToken, normalizeRecoveryCode, openServerSide } from './secrets';

/**
 * Checks a second factor for an account with 2FA enabled: a current TOTP code,
 * or a single-use recovery code. Each TOTP step is accepted once.
 */
export async function verifySecondFactor(
  deps: Deps,
  user: UserRow,
  code: string,
): Promise<boolean> {
  if (!user.totpSecretEnc) return false;
  const candidate = code.trim();

  if (/^\d{6}$/.test(candidate)) {
    const config = parseTotp(openServerSide(deps.config.encryptionKey, user.totpSecretEnc));
    const counter = verifyTotp(config, candidate);
    if (counter === null || counter <= user.totpLastCounter) return false;
    await deps.db
      .update(schema.users)
      .set({ totpLastCounter: counter })
      .where(eq(schema.users.id, user.id));
    return true;
  }

  const normalized = normalizeRecoveryCode(candidate);
  if (normalized.length !== 16) return false;
  const used = await deps.db
    .update(schema.recoveryCodes)
    .set({ usedAt: new Date() })
    .where(
      and(
        eq(schema.recoveryCodes.userId, user.id),
        eq(schema.recoveryCodes.codeHash, hashToken(normalized)),
        isNull(schema.recoveryCodes.usedAt),
      ),
    )
    .returning({ id: schema.recoveryCodes.id });
  return used.length === 1;
}
