import nodemailer from 'nodemailer';
import type { Config } from '../config';

export interface Mailer {
  /** Resolves true when the message was handed to an SMTP server. */
  sendInvite(
    to: string,
    inviterEmail: string,
    projectName: string | null,
    url: string,
  ): Promise<boolean>;
}

export function createMailer(config: Config): Mailer {
  if (!config.smtpUrl) return { sendInvite: async () => false };
  const transport = nodemailer.createTransport(config.smtpUrl);
  return {
    async sendInvite(to, inviterEmail, projectName, url) {
      const what = projectName ? `the project "${projectName}"` : 'this crypwt instance';
      try {
        await transport.sendMail({
          from: config.mailFrom,
          to,
          subject: projectName ? `Access to ${projectName}` : 'You have been invited to crypwt',
          text: `${inviterEmail} gave you access to ${what}.\n\nCreate your account:\n${url}\n\nThe link expires in 14 days.\n`,
        });
        return true;
      } catch (error) {
        console.error('invite email failed:', error instanceof Error ? error.message : error);
        return false;
      }
    },
  };
}
