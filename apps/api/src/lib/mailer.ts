import nodemailer from 'nodemailer';
import type { Config } from '../config';

/** What the invite grants: a project, an organization, or (null) just an account. */
export interface InviteTarget {
  kind: 'project' | 'organization';
  name: string;
}

export interface Mailer {
  /** Resolves true when the message was handed to an SMTP server. */
  sendInvite(
    to: string,
    inviterEmail: string,
    target: InviteTarget | null,
    url: string,
  ): Promise<boolean>;
  /** A plain-text notice to a project watcher. Resolves false without SMTP or on failure. */
  sendNotification(to: string, subject: string, text: string): Promise<boolean>;
}

export function createMailer(config: Config): Mailer {
  if (!config.smtpUrl) {
    return { sendInvite: async () => false, sendNotification: async () => false };
  }
  const transport = nodemailer.createTransport(config.smtpUrl);
  return {
    async sendInvite(to, inviterEmail, target, url) {
      const what = target ? `the ${target.kind} "${target.name}"` : 'this crypwt instance';
      try {
        await transport.sendMail({
          from: config.mailFrom,
          to,
          subject: target ? `Access to ${target.name}` : 'You have been invited to crypwt',
          text: `${inviterEmail} gave you access to ${what}.\n\nCreate your account:\n${url}\n\nThe link expires in 14 days.\n`,
        });
        return true;
      } catch (error) {
        console.error('invite email failed:', error instanceof Error ? error.message : error);
        return false;
      }
    },
    async sendNotification(to, subject, text) {
      try {
        await transport.sendMail({ from: config.mailFrom, to, subject, text });
        return true;
      } catch (error) {
        console.error('notification email failed:', error instanceof Error ? error.message : error);
        return false;
      }
    },
  };
}
