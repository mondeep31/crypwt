'use client';

import {
  derivePasswordKeys,
  enrollPassword,
  enrollRecovery,
  fingerprint,
  fromBase64Url,
} from '@crypwt/crypto';
import { MIN_PASSWORD_LENGTH, type ApiTokenInfo, type SessionInfo } from '@crypwt/shared';
import QRCode from 'qrcode';
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react';
import {
  Badge,
  Button,
  CopyButton,
  ErrorText,
  Field,
  Input,
  Muted,
  Panel,
  RevealOnce,
  Section,
} from '@/components/ui';
import { api, errorMessage, useUnlocked, useVault } from '@/lib/vault-context';

function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = useCallback(async (action: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await action();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run };
}

function Row({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">{children}</div>
  );
}

function AccountSection() {
  const { account } = useUnlocked();
  const print = fingerprint(fromBase64Url(account.publicKey));
  return (
    <Section title="Account">
      <Panel className="divide-y divide-line">
        <Row>
          <span className="text-muted">Email</span>
          <span>{account.email}</span>
        </Row>
        <Row>
          <span className="text-muted">Key fingerprint</span>
          <span className="flex items-center gap-3 font-mono text-[12px]">
            {print}
            <CopyButton value={print} />
          </span>
        </Row>
      </Panel>
      <Muted>
        Compare fingerprints out of band before sharing something sensitive with a person.
      </Muted>
    </Section>
  );
}

function PasswordSection() {
  const { account, vault } = useUnlocked();
  const { setAccount } = useVault();
  const { busy, error, run } = useAction();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [done, setDone] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState('');
  const [asking, setAsking] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState('');

  const authKeyFor = async (password: string) =>
    (await derivePasswordKeys(password, account.kdfSalt, account.kdfParams)).authKey;

  const change = (event: FormEvent) => {
    event.preventDefault();
    setDone(false);
    void run(async () => {
      if (next.length < MIN_PASSWORD_LENGTH)
        throw new Error(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
      // A typo here would lock the account until the recovery key is used.
      if (next !== repeat) throw new Error('New passwords do not match.');
      const enrolled = await enrollPassword(vault.exportAccountKey(), next);
      await api.account.changePassword({ currentAuthKey: await authKeyFor(current), ...enrolled });
      setAccount(await api.account.get());
      setCurrent('');
      setNext('');
      setRepeat('');
      setDone(true);
    });
  };

  const newRecoveryKey = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      const { recoveryKey: shown, ...recovery } = enrollRecovery(vault.exportAccountKey());
      await api.account.rotateRecoveryKey({
        authKey: await authKeyFor(confirmPassword),
        ...recovery,
      });
      setConfirmPassword('');
      setAsking(false);
      setRecoveryKey(shown);
    });
  };

  return (
    <Section title="Master password">
      <form onSubmit={change} className="grid gap-3 sm:grid-cols-[1fr_1fr_1fr_auto] sm:items-end">
        <Field label="Current">
          <Input
            type="password"
            autoComplete="current-password"
            required
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="New">
          <Input
            type="password"
            autoComplete="new-password"
            required
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
        <Field label="Repeat new">
          <Input
            type="password"
            autoComplete="new-password"
            required
            value={repeat}
            onChange={(e) => setRepeat(e.target.value)}
          />
        </Field>
        <Button type="submit" busy={busy}>
          Change
        </Button>
      </form>
      <ErrorText>{error}</ErrorText>
      {done && <Muted>Password changed. Other sessions were signed out.</Muted>}
      {recoveryKey && (
        <RevealOnce
          title="New recovery key"
          value={recoveryKey}
          note="The previous recovery key no longer works."
        />
      )}
      {!recoveryKey && !asking && (
        <Button variant="ghost" onClick={() => setAsking(true)}>
          Issue a new recovery key
        </Button>
      )}
      {asking && (
        <form onSubmit={newRecoveryKey} className="flex flex-wrap gap-2 sm:flex-nowrap">
          <Input
            type="password"
            autoComplete="current-password"
            placeholder="Master password"
            required
            autoFocus
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
          />
          <Button type="submit" busy={busy}>
            Issue key
          </Button>
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setAsking(false);
              setConfirmPassword('');
            }}
          >
            Cancel
          </Button>
        </form>
      )}
    </Section>
  );
}

function TwoFactorSection() {
  const { account } = useUnlocked();
  const { setAccount } = useVault();
  const { busy, error, run } = useAction();
  const [setup, setSetup] = useState<{ secret: string; qr: string }>();
  const [code, setCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>();
  const [disabling, setDisabling] = useState(false);
  const [password, setPassword] = useState('');

  const cancel = () => {
    setSetup(undefined);
    setDisabling(false);
    setCode('');
    setPassword('');
  };

  const start = () =>
    run(async () => {
      setCode('');
      const { secret, uri } = await api.account.totpSetup();
      setSetup({ secret, qr: await QRCode.toDataURL(uri, { margin: 1, width: 168 }) });
    });

  const enable = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      setRecoveryCodes((await api.account.totpEnable(code)).recoveryCodes);
      setSetup(undefined);
      setCode('');
      setAccount(await api.account.get());
    });
  };

  const disable = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      const { authKey } = await derivePasswordKeys(password, account.kdfSalt, account.kdfParams);
      await api.account.totpDisable(authKey, code);
      setPassword('');
      setCode('');
      setDisabling(false);
      setRecoveryCodes(undefined);
      setAccount(await api.account.get());
    });
  };

  return (
    <Section
      title="Two-factor login"
      action={
        account.totpEnabled
          ? !disabling && (
              <Button
                onClick={() => {
                  setCode('');
                  setDisabling(true);
                }}
              >
                Turn off
              </Button>
            )
          : !setup && (
              <Button onClick={() => void start()} busy={busy}>
                Turn on
              </Button>
            )
      }
    >
      <Muted>
        {account.totpEnabled ? 'A code from your authenticator is required at login.' : 'Off.'}
      </Muted>
      {disabling && (
        <form onSubmit={disable} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
          <Input
            type="password"
            autoComplete="current-password"
            placeholder="Master password"
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <Input
            placeholder="Two-factor or recovery code"
            autoComplete="one-time-code"
            required
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          <Button type="submit" busy={busy}>
            Turn off
          </Button>
          <Button type="button" variant="ghost" onClick={cancel}>
            Cancel
          </Button>
        </form>
      )}
      {setup && (
        <Panel className="flex flex-wrap gap-5 p-4">
          <img
            src={setup.qr}
            alt="Authenticator QR code"
            width={168}
            height={168}
            className="rounded"
          />
          <form onSubmit={enable} className="min-w-56 flex-1 space-y-3">
            <Field label="Or enter this secret">
              <code className="block break-all font-mono text-[12px]">{setup.secret}</code>
            </Field>
            <Field label="Code from the app">
              <Input
                inputMode="numeric"
                pattern="\d{6}"
                required
                autoFocus
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </Field>
            <div className="flex gap-2">
              <Button variant="primary" type="submit" busy={busy}>
                Confirm
              </Button>
              <Button type="button" variant="ghost" onClick={cancel}>
                Cancel
              </Button>
            </div>
          </form>
        </Panel>
      )}
      <ErrorText>{error}</ErrorText>
      {recoveryCodes && (
        <RevealOnce
          title="Recovery codes"
          value={recoveryCodes.join('\n')}
          note="Each works once if you lose the authenticator. Shown only now."
        />
      )}
    </Section>
  );
}

function AgentSection() {
  const { account } = useUnlocked();
  const { setAccount, sync } = useVault();
  const { busy, error, run } = useAction();
  const [tokens, setTokens] = useState<ApiTokenInfo[]>([]);
  const [name, setName] = useState('');
  const [created, setCreated] = useState('');
  const [endpoint, setEndpoint] = useState('/api/mcp');

  const load = useCallback(() => api.account.tokens().then((r) => setTokens(r.tokens)), []);
  useEffect(() => {
    void load();
    setEndpoint(`${window.location.origin}/api/mcp`);
  }, [load]);

  const create = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      setCreated((await api.account.createToken({ name: name.trim() })).token);
      setName('');
      await load();
    });
  };

  return (
    <Section title="Agents (MCP)">
      <Muted>
        Agents see project and secret names and can manage sharing. They never receive values.
      </Muted>
      <Panel className="divide-y divide-line">
        <Row>
          <span className="text-muted">Endpoint</span>
          <span className="flex items-center gap-3 font-mono text-[12px]">
            {endpoint}
            <CopyButton value={endpoint} />
          </span>
        </Row>
        <Row>
          <span>Ask me before an agent share takes effect</span>
          <Button
            busy={busy}
            onClick={() =>
              void run(async () => {
                setAccount(
                  await api.account.update({ confirmAgentShares: !account.confirmAgentShares }),
                );
                // Turning confirmation off releases held shares now, not at the next sync.
                await sync();
              })
            }
          >
            {account.confirmAgentShares ? 'On' : 'Off'}
          </Button>
        </Row>
        {tokens.map((token) => (
          <Row key={token.id}>
            <span className="flex items-center gap-2">
              {token.name}
              <Badge>
                {token.lastUsedAt
                  ? `used ${new Date(token.lastUsedAt).toLocaleDateString()}`
                  : 'unused'}
              </Badge>
            </span>
            <Button
              variant="ghost"
              className="hover:text-danger"
              onClick={() =>
                void run(async () => {
                  await api.account.revokeToken(token.id);
                  await load();
                })
              }
            >
              Revoke
            </Button>
          </Row>
        ))}
      </Panel>
      <form onSubmit={create} className="flex gap-2">
        <Input
          placeholder="Token name"
          required
          maxLength={80}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button type="submit" busy={busy}>
          Create token
        </Button>
      </form>
      <ErrorText>{error}</ErrorText>
      {created && (
        <RevealOnce
          title="API token"
          value={created}
          note="Shown once. Use it as the bearer token for the endpoint above."
        />
      )}
    </Section>
  );
}

function SessionsSection() {
  const { error, run } = useAction();
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const load = useCallback(() => api.account.sessions().then((r) => setSessions(r.sessions)), []);
  useEffect(() => void load(), [load]);

  return (
    <Section title="Sessions">
      <Panel className="divide-y divide-line">
        {sessions.map((session) => (
          <Row key={session.id}>
            <span className="flex min-w-0 items-center gap-2">
              <span className="uppercase text-[11px] font-semibold text-muted">{session.kind}</span>
              <span className="truncate text-[13px] text-muted">
                {session.ip ?? 'unknown address'} · active{' '}
                {new Date(session.lastUsedAt).toLocaleString()}
              </span>
              {session.current && <Badge>this one</Badge>}
            </span>
            {!session.current && (
              <Button
                variant="ghost"
                className="hover:text-danger"
                onClick={() =>
                  void run(async () => {
                    await api.account.revokeSession(session.id);
                    await load();
                  })
                }
              >
                Sign out
              </Button>
            )}
          </Row>
        ))}
      </Panel>
      <ErrorText>{error}</ErrorText>
    </Section>
  );
}

function InstanceSection() {
  const { busy, error, run } = useAction();
  const [email, setEmail] = useState('');
  const [link, setLink] = useState('');
  const [notice, setNotice] = useState('');

  const invite = (event: FormEvent) => {
    event.preventDefault();
    setLink('');
    setNotice('');
    void run(async () => {
      const result = await api.admin.invite(email);
      if (result.emailed) setNotice(`Invite emailed to ${result.email}.`);
      else setLink(result.inviteUrl ?? '');
      setEmail('');
    });
  };

  return (
    <Section title="Instance">
      <Muted>
        Registration is by invite. Sharing a project with a new address also invites it.
      </Muted>
      <form onSubmit={invite} className="flex gap-2">
        <Input
          type="email"
          placeholder="Email address"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <Button type="submit" busy={busy}>
          Invite
        </Button>
      </form>
      <ErrorText>{error}</ErrorText>
      {notice && <Muted>{notice}</Muted>}
      {link && (
        <RevealOnce
          title="Invite link"
          value={link}
          note="Send it to the invited address. It expires in 14 days."
        />
      )}
    </Section>
  );
}

export default function SettingsPage() {
  const { account } = useUnlocked();
  return (
    <div className="space-y-10">
      <h1 className="text-xl font-semibold tracking-tight">Account settings</h1>
      <AccountSection />
      <PasswordSection />
      <TwoFactorSection />
      <AgentSection />
      <SessionsSection />
      {account.isAdmin && <InstanceSection />}
    </div>
  );
}
