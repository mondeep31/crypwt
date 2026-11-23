import {
  WEBHOOK_EVENTS,
  type ApiClient,
  type WebhookEvent,
  type WebhookInfo,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { CliError, confirm, info, out, table } from '../prompt';
import { findOrg, findProject, openApi } from '../session';

const projectOf = (program: Command) => program.opts<{ project?: string }>().project;
/** `crypwt org -o <name> webhook ...`: the org option sits two levels up. */
const orgOf = (command: Command) => command.parent?.parent?.opts<{ org?: string }>().org;

function parseEvents(value: string): WebhookEvent[] {
  const events = value
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean);
  const unknown = events.filter((e) => !(WEBHOOK_EVENTS as readonly string[]).includes(e));
  if (events.length === 0 || unknown.length > 0) {
    throw new CliError(`events must be a comma-separated list of: ${WEBHOOK_EVENTS.join(', ')}`);
  }
  return [...new Set(events)] as WebhookEvent[];
}

async function findWebhook(api: ApiClient, orgId: string, id: string): Promise<WebhookInfo> {
  const { webhooks } = await api.orgs.webhooks(orgId);
  const matches = webhooks.filter((w) => w.id === id || w.id.startsWith(id));
  if (matches.length !== 1) {
    throw new CliError(matches.length ? `"${id}" matches several webhooks` : `no webhook ${id}`);
  }
  return matches[0]!;
}

function status(w: WebhookInfo): string {
  if (!w.enabled) return 'disabled';
  if (!w.lastDeliveryAt) return 'never delivered';
  const when = w.lastDeliveryAt.replace('T', ' ').slice(0, 19);
  return w.lastError ? `${when} failed: ${w.lastError}` : `${when} ok (${w.lastStatus})`;
}

/** `crypwt watch` / `unwatch`, and `crypwt org webhook ...`. Call after the org commands. */
export function registerNotificationCommands(program: Command): void {
  program
    .command('watch')
    .description('get an email when anything in the project changes (needs SMTP on the server)')
    .action(async () => {
      const { api } = await openApi();
      const found = await findProject(api, projectOf(program));
      await api.projects.watch(found.id);
      info(`Watching "${found.name}". Changes by others are emailed to you.`);
    });

  program
    .command('unwatch')
    .description('stop the change emails for the project')
    .action(async () => {
      const { api } = await openApi();
      const found = await findProject(api, projectOf(program));
      await api.projects.unwatch(found.id);
      info(`No longer watching "${found.name}".`);
    });

  const org = program.commands.find((c) => c.name() === 'org');
  if (!org) throw new Error('register the org commands first');
  const webhook = org
    .command('webhook')
    .description('signed HTTP notifications for org activity (owners only)');

  webhook
    .command('list')
    .alias('ls')
    .description('webhooks of the organization')
    .action(async (_opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const { webhooks } = await api.orgs.webhooks(found.id);
      out(
        table(
          webhooks.map((w) => [w.id.slice(0, 8), w.url, w.events.join(','), status(w)]),
          ['ID', 'URL', 'EVENTS', 'LAST DELIVERY'],
        ),
      );
    });

  webhook
    .command('add <url>')
    .description('add a webhook; prints its signing secret once')
    .option('-e, --events <list>', `comma-separated: ${WEBHOOK_EVENTS.join(',')}`, 'secret,member')
    .action(async (url: string, opts: { events: string }, command: Command) => {
      const events = parseEvents(opts.events);
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const created = await api.orgs.addWebhook(found.id, { url, events });
      info(`Added webhook ${created.webhook.id.slice(0, 8)} for ${events.join(', ')} events.`);
      info('Signing secret, shown once. Verify the x-crypwt-signature header with it:');
      out(created.secret);
    });

  webhook
    .command('rm <id>')
    .alias('remove')
    .description('remove a webhook (id or its first characters)')
    .action(async (id: string, _opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const hook = await findWebhook(api, found.id, id);
      await api.orgs.removeWebhook(found.id, hook.id);
      info(`Removed the webhook to ${hook.url}.`);
    });

  for (const enabled of [false, true]) {
    webhook
      .command(`${enabled ? 'enable' : 'disable'} <id>`)
      .description(
        enabled
          ? 'switch a webhook back on (its address is checked again)'
          : 'switch a webhook off; queued deliveries are dropped',
      )
      .action(async (id: string, _opts: unknown, command: Command) => {
        const { api } = await openApi();
        const found = await findOrg(api, orgOf(command));
        const hook = await findWebhook(api, found.id, id);
        await api.orgs.updateWebhook(found.id, hook.id, { enabled });
        info(`${enabled ? 'Enabled' : 'Disabled'} the webhook to ${hook.url}.`);
      });
  }

  webhook
    .command('rotate <id>')
    .description('replace the signing secret; prints the new one once')
    .option('-y, --yes', 'do not ask')
    .action(async (id: string, opts: { yes?: boolean }, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const hook = await findWebhook(api, found.id, id);
      const question = `Replace the signing secret of ${hook.url}? The old one stops verifying at once.`;
      if (!opts.yes && !(await confirm(question))) throw new CliError('not rotated');
      const rotated = await api.orgs.rotateWebhookSecret(found.id, hook.id);
      info('New signing secret, shown once. Update your receiver with it:');
      out(rotated.secret);
    });

  webhook
    .command('test <id>')
    .description('send a webhook.test event now and show the result')
    .action(async (id: string, _opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const hook = await findWebhook(api, found.id, id);
      const result = await api.orgs.testWebhook(found.id, hook.id);
      if (result.lastError) throw new CliError(`delivery failed: ${result.lastError}`);
      info(`Delivered (HTTP ${result.lastStatus}).`);
    });
}
