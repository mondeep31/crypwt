'use client';

import {
  AGENT_SHARE_MODES,
  domainSchema,
  type AgentShareMode,
  type OrgPolicy,
  type OrgPolicyPatch,
} from '@crypwt/shared';
import { useState, type FormEvent, type ReactNode } from 'react';
import { Badge, Button, ErrorText, Input, Muted, Panel, Section, Select } from '@/components/ui';
import { useOrg, useOrgs } from '@/lib/org-context';
import { api, errorMessage } from '@/lib/vault-context';

const AGENT_SHARE_LABELS: Record<AgentShareMode, string> = {
  allow: 'Allowed',
  confirm: 'Need approval',
  off: 'Not allowed',
};

function Row({
  title,
  description,
  children,
}: {
  title: string;
  description: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
      <div className="min-w-0 max-w-prose">
        <p className="font-semibold">{title}</p>
        <Muted>{description}</Muted>
      </div>
      <div className="flex shrink-0 items-center gap-2">{children}</div>
    </div>
  );
}

const onOff = (value: boolean) => (value ? 'On' : 'Off');
const domainsText = (policy: OrgPolicy) => policy.allowedEmailDomains.join(', ');

/** The org's security policy: owners edit it, everyone else sees what applies to them. */
export function OrgSecuritySection() {
  const org = useOrg();
  const { refresh } = useOrgs();
  const policy = org.policy;
  const isOwner = org.role === 'owner';
  const [domains, setDomains] = useState(domainsText(policy));
  const [busy, setBusy] = useState<keyof OrgPolicy | null>(null);
  const [error, setError] = useState('');

  async function save(key: keyof OrgPolicy, patch: OrgPolicyPatch) {
    setError('');
    setBusy(key);
    try {
      const updated = await api.orgs.update(org.id, { policy: patch });
      setDomains(domainsText(updated.policy));
      await refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
    setBusy(null);
  }

  function saveDomains(event: FormEvent) {
    event.preventDefault();
    const list = domains
      .split(',')
      .map((d) => d.trim())
      .filter(Boolean);
    const invalid = list.find((d) => !domainSchema.safeParse(d).success);
    if (invalid) {
      setError(`"${invalid}" is not a domain name`);
      return;
    }
    void save('allowedEmailDomains', { allowedEmailDomains: list });
  }

  const toggle = (key: 'require2fa' | 'shareLinks' | 'breachCheck') =>
    isOwner ? (
      <Button busy={busy === key} onClick={() => void save(key, { [key]: !policy[key] })}>
        {onOff(policy[key])}
      </Button>
    ) : (
      <Badge tone={policy[key] ? 'ok' : 'neutral'}>{onOff(policy[key])}</Badge>
    );

  const domainsChanged = domains.trim() !== domainsText(policy);

  return (
    <Section
      title="Security"
      description={
        isOwner
          ? 'Rules for everyone in this organization. Changes are recorded in the audit log.'
          : 'Rules set by the owners of this organization.'
      }
    >
      <ErrorText>{error}</ErrorText>
      <Panel className="divide-y divide-line">
        <Row
          title="Require two-factor login"
          description="Members need an authenticator code or a passkey to open anything here. Owners can always change this setting."
        >
          {toggle('require2fa')}
        </Row>
        <Row
          title="Allowed email domains"
          description="Only these addresses can be added or invited. Leave empty to allow any. People already in are not affected."
        >
          {isOwner ? (
            <form onSubmit={saveDomains} className="flex items-center gap-2">
              <Input
                className="h-9 w-56"
                placeholder="example.com, example.org"
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
                aria-label="Allowed email domains"
              />
              <Button
                type="submit"
                busy={busy === 'allowedEmailDomains'}
                disabled={!domainsChanged}
              >
                Save
              </Button>
            </form>
          ) : (
            <Badge>{domainsText(policy) || 'Any'}</Badge>
          )}
        </Row>
        <Row
          title="One-time share links"
          description="Whether members may send a secret as a link that opens once."
        >
          {toggle('shareLinks')}
        </Row>
        <Row
          title="Agent shares"
          description="What happens when an agent (MCP) shares a project. With approval, a person must confirm before the key is handed over."
        >
          {isOwner ? (
            <Select
              className="w-40"
              value={policy.agentShares}
              disabled={busy === 'agentShares'}
              onChange={(e) =>
                void save('agentShares', { agentShares: e.target.value as AgentShareMode })
              }
              aria-label="Agent shares"
            >
              {AGENT_SHARE_MODES.map((mode) => (
                <option key={mode} value={mode}>
                  {AGENT_SHARE_LABELS[mode]}
                </option>
              ))}
            </Select>
          ) : (
            <Badge>{AGENT_SHARE_LABELS[policy.agentShares]}</Badge>
          )}
        </Row>
        <Row
          title="Breach check"
          description="Lets the apps check passwords against known breaches. Only a short hash prefix leaves the device."
        >
          {toggle('breachCheck')}
        </Row>
      </Panel>
    </Section>
  );
}
