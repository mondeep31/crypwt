'use client';

import { createAccount, derivePasswordKeys, unwrapAccountKey, wipe } from '@crypwt/crypto';
import {
  ApiError,
  createApiClient,
  Vault,
  type Account,
  type ApiClient,
  type KeyRequest,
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

/** Same origin: the Next.js proxy forwards `/api` to the API server. */
export const api: ApiClient = createApiClient({ baseUrl: '/api' });

const IDLE_LOCK_MS = 15 * 60_000;
const SYNC_INTERVAL_MS = 60_000;

type State =
  | { status: 'loading' }
  | { status: 'anonymous' }
  /** A valid session, but the keys are not in memory (page reload or auto-lock). */
  | { status: 'locked'; account: Account }
  | { status: 'unlocked'; account: Account; vault: Vault };

interface VaultContext {
  state: State;
  /** Agent-created shares this account has chosen to confirm by hand. */
  pendingShares: KeyRequest[];
  login(email: string, password: string, totpCode?: string): Promise<void>;
  register(email: string, password: string, inviteToken?: string): Promise<string>;
  unlock(password: string): Promise<void>;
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
  const stateRef = useRef(state);
  stateRef.current = state;

  useEffect(() => {
    api.account
      .get()
      .then((account) => setState({ status: 'locked', account }))
      .catch(() => setState({ status: 'anonymous' }));
  }, []);

  const sync = useCallback(async () => {
    const current = stateRef.current;
    if (current.status !== 'unlocked') return;
    try {
      const result = await current.vault.maintain();
      setPendingShares(result.awaitingConfirmation);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        current.vault.lock();
        setState({ status: 'anonymous' });
      }
    }
  }, []);

  const open = useCallback(
    (account: Account, vault: Vault) => {
      setState({ status: 'unlocked', account, vault });
      stateRef.current = { status: 'unlocked', account, vault };
      void sync();
    },
    [sync],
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
      open(account, Vault.fromAccountKey(api, account, accountKey));
    },
    [open],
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
      open(account, Vault.fromAccountKey(api, account, keys.accountKey));
      return keys.recoveryKey;
    },
    [open],
  );

  const unlock = useCallback(
    async (password: string) => {
      const account = await api.account.get();
      open(account, await Vault.unlock(api, account, password));
    },
    [open],
  );

  const lock = useCallback(() => {
    const current = stateRef.current;
    if (current.status !== 'unlocked') return;
    current.vault.lock();
    setPendingShares([]);
    setState({ status: 'locked', account: current.account });
  }, []);

  const logout = useCallback(async () => {
    const current = stateRef.current;
    if (current.status === 'unlocked') current.vault.lock();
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

  // Drop the keys after a period without input.
  useEffect(() => {
    if (state.status !== 'unlocked') return;
    let timer = setTimeout(lock, IDLE_LOCK_MS);
    const reset = () => {
      clearTimeout(timer);
      timer = setTimeout(lock, IDLE_LOCK_MS);
    };
    const events = ['pointerdown', 'keydown'] as const;
    for (const event of events) window.addEventListener(event, reset, { passive: true });
    return () => {
      clearTimeout(timer);
      for (const event of events) window.removeEventListener(event, reset);
    };
  }, [state.status, lock]);

  const value = useMemo<VaultContext>(
    () => ({
      state,
      pendingShares,
      login,
      register,
      unlock,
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
      login,
      register,
      unlock,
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
