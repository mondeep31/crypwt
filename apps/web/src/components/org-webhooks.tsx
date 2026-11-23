'use client';

import { WEBHOOK_EVENTS, type WebhookEvent, type WebhookInfo } from '@crypwt/shared';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useConfirm } from '@/components/dialog';
import {
  Badge,
  Button,
  ErrorText,
  Field,
  Input,
  Muted,
  Panel,
  RevealOnce,
  Section,
  timeAgo,
} from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

const EVENT_HELP: Record<WebhookEvent, string> = {
  secret: 'created, changed, renamed, deleted',
  attachment: 'files added or removed',
  member: 'shared, removed, role changes, key handovers',
  project: 'created, renamed, deleted, key rotated',
  share: 'one-time links created, opened, revoked',
  org: 'members, settings, webhooks',
};

/** Org settings (owners): signed HTTP notifications of org activity. */
export function OrgWebhooksSection({ orgId }: { orgId: string }) {
  const confirm = useConfirm();
  const [webhooks, setWebhooks] = useState<WebhookInfo[]>();
  const [url, setUrl] = useState('');
  const [events, setEvents] = useState<WebhookEvent[]>(['secret', 'member']);
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(
    () =>
      api.orgs.webhooks(orgId).then(
        (r) => setWebhooks(r.webhooks),
        (e) => setError(errorMessage(e)),
      ),
    [orgId],
  );
  useEffect(() => void load(), [load]);

  async function attempt(key: string, action: () => Promise<void>) {
    setBusy(key);
    setError('');
    try {
      await action();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy('');
    }
  }

  function add(event: FormEvent) {
    event.preventDefault();
    void attempt('add', async () => {
      const created = await api.orgs.addWebhook(orgId, { url: url.trim(), events });
      setSecret(created.secret);
      setUrl('');
      await load();
    });
  }

  function test(hook: WebhookInfo) {
    void attempt(hook.id, async () => {
      replace(await api.orgs.testWebhook(orgId, hook.id));
    });
  }

  const replace = (updated: WebhookInfo) =>
    setWebhooks((list) => list?.map((w) => (w.id === updated.id ? updated : w)));

  function setEnabled(hook: WebhookInfo, enabled: boolean) {
    void attempt(hook.id, async () => {
      replace(await api.orgs.updateWebhook(orgId, hook.id, { enabled }));
    });
  }

  async function rotate(hook: WebhookInfo) {
    const ok = await confirm({
      title: 'Replace the signing secret?',
      body: `The old secret stops verifying at once, so ${hook.url} rejects deliveries until you give it the new one.`,
      confirmLabel: 'Replace secret',
    });
    if (!ok) return;
    void attempt(hook.id, async () => {
      const rotated = await api.orgs.rotateWebhookSecret(orgId, hook.id);
      setSecret(rotated.secret);
      replace(rotated.webhook);
    });
  }

  async function remove(hook: WebhookInfo) {
    const ok = await confirm({
      title: 'Delete this webhook?',
      body: `${hook.url} stops receiving events. Queued deliveries are dropped.`,
      confirmLabel: 'Delete webhook',
      danger: true,
    });
    if (!ok) return;
    void attempt(hook.id, async () => {
      await api.orgs.removeWebhook(orgId, hook.id);
      await load();
    });
  }

  const toggle = (name: WebhookEvent) =>
    setEvents((list) => (list.includes(name) ? list.filter((e) => e !== name) : [...list, name]));

  return (
    <Section
      title="Webhooks"
      description="POST a signed JSON notice to your endpoint when something happens in this organization."
    >
      <Muted>
        Payloads hold the action, project, target label or email, who acted and when: never a secret
        value or ciphertext. Reads are not sent. Each request carries an{' '}
        <code className="font-mono text-[12px]">x-crypwt-signature</code> header, an HMAC-SHA256 of
        the body under the signing secret. Targets must be public https URLs.
      </Muted>

      {secret && (
        <RevealOnce
          title="Signing secret"
          value={secret}
          note="Shown once. Store it with your receiver to verify the signature header."
        />
      )}

      <Panel className="p-4">
        <form onSubmit={add} className="space-y-4">
          <Field label="Endpoint URL">
            <Input
              required
              type="url"
              placeholder="https://hooks.example.com/crypwt"
              maxLength={2000}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </Field>
          <fieldset>
            <legend className="mb-1.5 text-[12px] font-medium text-muted">Events</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {WEBHOOK_EVENTS.map((name) => (
                <label key={name} className="flex items-start gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={events.includes(name)}
                    onChange={() => toggle(name)}
                  />
                  <span>
                    <span className="font-medium">{name}</span>{' '}
                    <span className="text-faint">{EVENT_HELP[name]}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="flex justify-end">
            <Button
              variant="primary"
              type="submit"
              busy={busy === 'add'}
              disabled={events.length === 0 || !url.trim()}
            >
              Add webhook
            </Button>
          </div>
        </form>
      </Panel>

      {webhooks && webhooks.length === 0 && <Muted>No webhooks yet.</Muted>}
      {webhooks && webhooks.length > 0 && (
        <Panel className="divide-y divide-line">
          {webhooks.map((hook) => (
            <div
              key={hook.id}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <div className="min-w-0 space-y-1">
                <p className="truncate font-mono text-[12px]">{hook.url}</p>
                <div className="flex flex-wrap items-center gap-1">
                  {hook.events.map((e) => (
                    <Badge key={e}>{e}</Badge>
                  ))}
                  {!hook.enabled && <Badge tone="warn">disabled</Badge>}
                </div>
                <p className="text-[12px] text-faint">
                  {!hook.lastDeliveryAt ? (
                    'No deliveries yet'
                  ) : hook.lastError ? (
                    <span className="text-danger">
                      Failed {timeAgo(hook.lastDeliveryAt)}: {hook.lastError}
                    </span>
                  ) : (
                    `Delivered ${timeAgo(hook.lastDeliveryAt)} (HTTP ${hook.lastStatus})`
                  )}
                </p>
              </div>
              <div className="flex items-center gap-3">
                <Button variant="ghost" busy={busy === hook.id} onClick={() => test(hook)}>
                  Test
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy === hook.id}
                  onClick={() => setEnabled(hook, !hook.enabled)}
                >
                  {hook.enabled ? 'Disable' : 'Enable'}
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy === hook.id}
                  onClick={() => void rotate(hook)}
                >
                  Rotate secret
                </Button>
                <Button
                  variant="ghost"
                  className="hover:text-danger"
                  disabled={busy === hook.id}
                  onClick={() => void remove(hook)}
                >
                  Delete
                </Button>
              </div>
            </div>
          ))}
        </Panel>
      )}
      <ErrorText>{error}</ErrorText>
    </Section>
  );
}
