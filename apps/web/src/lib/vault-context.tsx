'use client';

import {
  createAccount,
  decrypt,
  derivePasswordKeys,
  encrypt,
  fromBase64Url,
  unwrapAccountKey,
  unwrapAccountKeyWithPasskey,
  wipe,
} from '@crypwt/crypto';
import {
  ApiError,
  createApiClient,
  Vault,
  type Account,
  type ApiClient,
  type KeyRequest,
  type PasskeyUnlock,
} from '@crypwt/shared';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { getPasskey } from './passkey';

/** Same origin: the Next.js proxy forwards `/api` to the API server. */
export const api: ApiClient = createApiClient({ baseUrl: '/api' });

const SYNC_INTERVAL_MS = 60_000;
/** Fallback when the server cannot be asked; the server's own window is 10 minutes too. */
const UNLOCK_WINDOW_MS = 10 * 60_000;
const EXPIRY_CHECK_MS = 5_000;

/**
 * Keeps the vault open across reloads for the server's unlock window.
 * The browser stores the account key encrypted under a key that only the server holds,
 * and the server erases that key when the window ends, so the stored copy goes dead with it.
 */
const STORAGE_KEY = 'crypwt.unlock';
const unlockContext = (userId: string) => `crypwt:web-unlock:${userId}`;

function readStored(userId: string): string | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { userId?: string; sealed?: string };
    return parsed.userId === userId && typeof parsed.sealed === 'string' ? parsed.sealed : null;
  } catch {
    return null;
  }
}

function writeStored(userId: string, sealed: string): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ userId, sealed }));
  } catch {
    // Storage unavailable: the vault still works, it just will not survive a reload.
  }
}

function clearStored(): void {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

/** Starts a new server-side unlock window and stores the account key under its key. */
async function rememberUnlock(account: Account, vault: Vault): Promise<number> {
  try {
    const grant = await api.account.createUnlockGrant();
    const key = fromBase64Url(grant.key);
    const accountKey = vault.exportAccountKey();
    writeStored(account.id, encrypt(key, accountKey, unlockContext(account.id)));
    wipe(key, accountKey);
    return Date.now() + grant.expiresInMs;
  } catch {
    clearStored();
    return Date.now() + UNLOCK_WINDOW_MS;
  }
}

/** Reopens the vault after a reload if the server says the unlock window is still open. */
async function resumeUnlock(account: Account): Promise<{ vault: Vault; until: number } | null> {
  const sealed = readStored(account.id);
  if (!sealed) return null;
  try {
    const { grant } = await api.account.unlockGrant();
    if (!grant) {
      clearStored();
      return null;
    }
    const key = fromBase64Url(grant.key);
    const accountKey = decrypt(key, sealed, unlockContext(account.id));
    wipe(key);
    return {
      vault: Vault.fromAccountKey(api, account, accountKey),
      until: Date.now() + grant.expiresInMs,
    };
  } catch {
    clearStored();
    return null;
  }
}

type State =
  | { status: 'loading' }
  | { status: 'anonymous' }
  /** A valid session, but the keys are not in memory (unlock window ended, or locked by hand). */
  | { status: 'locked'; account: Account }
  /** `until` is when the server-side unlock window ends, in local time. */
  | { status: 'unlocked'; account: Account; vault: Vault; until: number };

interface VaultContext {
  state: State;
  /** Agent-created shares this account, or the project's org, wants confirmed by hand. */
  pendingShares: KeyRequest[];
  /** Goes up when unlocking set up something org and project lists should show. */
  orgsVersion: number;
  login(email: string, password: string, totpCode?: string): Promise<void>;
  /** Signs in and unlocks with a passkey instead of the master password. */
  loginWithPasskey(): Promise<void>;
  register(email: string, password: string, inviteToken?: string): Promise<string>;
  unlock(password: string): Promise<void>;
  unlockWithPasskey(): Promise<void>;
  lock(): void;
  logout(): Promise<void>;
  sync(): Promise<void>;
  approveShare(request: KeyRequest): Promise<void>;
  declineShare(request: KeyRequest): Promise<void>;
  setAccount(account: Account): void;
}

const Context = createContext<VaultContext | null>(null);

export function useVault(): VaultContext {
  const value = useContext(Context);
  if (!value) throw new Error('VaultProvider is missing');
  return value;
}

/** For pages behind the unlocked guard. */
export function useUnlocked(): { account: Account; vault: Vault } {
  const { state } = useVault();
  if (state.status !== 'unlocked') throw new Error('vault is locked');
  return state;
}

const sameRequest = (a: KeyRequest, b: KeyRequest) =>
  a.projectId === b.projectId && a.userId === b.userId;

export function VaultProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: 'loading' });
  const [pendingShares, setPendingShares] = useState<KeyRequest[]>([]);
  const [orgsVersion, setOrgsVersion] = useState(0);
  const stateRef = useRef(state);
  stateRef.current = state;

  const sync = useCallback(async () => {
    const current = stateRef.current;
    if (current.status !== 'unlocked') return;
    try {
      const result = await current.vault.maintain();
      setPendingShares(result.awaitingConfirmation);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        current.vault.lock();
        clearStored();
        setState({ status: 'anonymous' });
      }
    }
  }, []);

  const open = useCallback(
    (account: Account, vault: Vault, until: number) => {
      const next: State = { status: 'unlocked', account, vault, until };
      setState(next);
      stateRef.current = next;
      void sync();
      // The personal vault's project needs a key, which only a client can make.
      vault.ensurePersonalProject().then(
        (created) => created && setOrgsVersion((v) => v + 1),
        () => undefined, // Not worth interrupting unlock for; tried again next time.
      );
    },
    [sync],
  );

  useEffect(() => {
    let cancelled = false;
    api.account
      .get()
      .then(async (account) => {
        const resumed = await resumeUnlock(account);
        if (cancelled) {
          resumed?.vault.lock();
          return;
        }
        if (resumed) open(account, resumed.vault, resumed.until);
        else setState({ status: 'locked', account });
      })
      .catch(() => {
        if (!cancelled) setState({ status: 'anonymous' });
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  /** Opens the vault after the master password (or a passkey) was used, starting a new unlock window. */
  const openWithPassword = useCallback(
    async (account: Account, vault: Vault) => {
      open(account, vault, await rememberUnlock(account, vault));
    },
    [open],
  );

  const login = useCallback(
    async (email: string, password: string, totpCode?: string) => {
      const pre = await api.auth.prelogin(email);
      const { authKey, kek } = await derivePasswordKeys(password, pre.kdfSalt, pre.kdfParams);
      const { account } = await api.auth.login({
        email,
        authKey,
        totpCode: totpCode || undefined,
        client: 'web',
      });
      const accountKey = unwrapAccountKey(kek, account.wrappedAccountKey);
      wipe(kek);
      await openWithPassword(account, Vault.fromAccountKey(api, account, accountKey));
    },
    [openWithPassword],
  );

  const register = useCallback(
    async (email: string, password: string, inviteToken?: string) => {
      const keys = await createAccount(password);
      const { account } = await api.auth.register({
        email,
        authKey: keys.authKey,
        kdfSalt: keys.kdfSalt,
        kdfParams: keys.kdfParams,
        wrappedAccountKey: keys.wrappedAccountKey,
        recoveryAuthKey: keys.recoveryAuthKey,
        recoveryWrappedAccountKey: keys.recoveryWrappedAccountKey,
        publicKey: keys.publicKey,
        wrappedPrivateKey: keys.wrappedPrivateKey,
        inviteToken,
        client: 'web',
      });
      await openWithPassword(account, Vault.fromAccountKey(api, account, keys.accountKey));
      return keys.recoveryKey;
    },
    [openWithPassword],
  );

  const unlock = useCallback(
    async (password: string) => {
      const account = await api.account.get();
      await openWithPassword(account, await Vault.unlock(api, account, password));
    },
    [openWithPassword],
  );

  /** The passkey's PRF output opens its copy of the account key; it never leaves the browser. */
  const openWithPasskey = useCallback(
    async (account: Account, prf: Uint8Array, unlock: PasskeyUnlock) => {
      let accountKey: Uint8Array;
      try {
        accountKey = unwrapAccountKeyWithPasskey(
          prf,
          unlock.wrappedAccountKey,
          unlock.credentialId,
        );
      } catch {
        throw new Error(
          'This passkey could not unlock your vault. Use your master password, then remove and re-add the passkey in Settings.',
        );
      } finally {
        wipe(prf);
      }
      await openWithPassword(account, Vault.fromAccountKey(api, account, accountKey));
    },
    [openWithPassword],
  );

  const loginWithPasskey = useCallback(async () => {
    const options = await api.auth.passkeyOptions();
    const { credential, prf } = await getPasskey(options);
    const { account, passkey } = await api.auth.passkeyLogin(options.challengeId, credential);
    await openWithPasskey(account, prf, passkey);
  }, [openWithPasskey]);

  const unlockWithPasskey = useCallback(async () => {
    const options = await api.account.passkeyUnlockOptions();
    const { credential, prf } = await getPasskey(options);
    const passkey = await api.account.passkeyUnlock(options.challengeId, credential);
    await openWithPasskey(await api.account.get(), prf, passkey);
  }, [openWithPasskey]);

  const lock = useCallback(() => {
    const current = stateRef.current;
    if (current.status !== 'unlocked') return;
    current.vault.lock();
    clearStored();
    void api.account.endUnlockGrant().catch(() => undefined);
    setPendingShares([]);
    setState({ status: 'locked', account: current.account });
  }, []);

  const logout = useCallback(async () => {
    const current = stateRef.current;
    if (current.status === 'unlocked') current.vault.lock();
    clearStored();
    await api.auth.logout().catch(() => undefined);
    setPendingShares([]);
    setState({ status: 'anonymous' });
  }, []);

  const approveShare = useCallback(
    async (request: KeyRequest) => {
      const current = stateRef.current;
      if (current.status !== 'unlocked') return;
      await current.vault.fulfilKeyRequests(async (candidate) => sameRequest(candidate, request));
      await sync();
    },
    [sync],
  );

  const declineShare = useCallback(
    async (request: KeyRequest) => {
      await api.members.remove(request.projectId, request.userId);
      await sync();
    },
    [sync],
  );

  const setAccount = useCallback((account: Account) => {
    const current = stateRef.current;
    if (current.status !== 'unlocked') return;
    current.vault.account = account;
    setState({ ...current, account });
  }, []);

  // While open, keep handing keys to members that agents or other clients have added.
  useEffect(() => {
    if (state.status !== 'unlocked') return;
    const timer = setInterval(() => void sync(), SYNC_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [state.status, sync]);

  // Drop the keys when the unlock window ends. Timers are throttled in background tabs,
  // so also check on a short interval and whenever the tab comes back into view.
  const until = state.status === 'unlocked' ? state.until : null;
  useEffect(() => {
    if (until === null) return;
    const check = () => {
      if (Date.now() >= until) lock();
    };
    const timer = setTimeout(check, Math.max(0, until - Date.now()));
    const interval = setInterval(check, EXPIRY_CHECK_MS);
    document.addEventListener('visibilitychange', check);
    return () => {
      clearTimeout(timer);
      clearInterval(interval);
      document.removeEventListener('visibilitychange', check);
    };
  }, [until, lock]);

  const value = useMemo<VaultContext>(
    () => ({
      state,
      pendingShares,
      orgsVersion,
      login,
      loginWithPasskey,
      register,
      unlock,
      unlockWithPasskey,
      lock,
      logout,
      sync,
      approveShare,
      declineShare,
      setAccount,
    }),
    [
      state,
      pendingShares,
      orgsVersion,
      login,
      loginWithPasskey,
      register,
      unlock,
      unlockWithPasskey,
      lock,
      logout,
      sync,
      approveShare,
      declineShare,
      setAccount,
    ],
  );

  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) {
    return error.name === 'DecryptionError' ? 'Wrong password.' : error.message;
  }
  return 'Something went wrong.';
}
