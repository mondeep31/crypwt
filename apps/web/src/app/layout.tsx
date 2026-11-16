import type { Metadata } from 'next';
import { Manrope } from 'next/font/google';
import { connection } from 'next/server';
import type { ReactNode } from 'react';
import { VaultProvider } from '@/lib/vault-context';
import './globals.css';

const manrope = Manrope({ subsets: ['latin'], variable: '--font-manrope', display: 'swap' });

export const metadata: Metadata = {
  title: 'crypwt',
  robots: { index: false, follow: false },
  referrer: 'no-referrer',
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Rendered per request so the proxy's CSP nonce is applied to every script.
  await connection();
  return (
    <html lang="en" className={manrope.variable}>
      <body>
        <VaultProvider>{children}</VaultProvider>
      </body>
    </html>
  );
}
