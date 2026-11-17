import type { NextConfig } from 'next';

const config: NextConfig = {
  output: 'standalone',
  poweredByHeader: false,
  reactStrictMode: true,
  // Workspace packages ship TypeScript source.
  transpilePackages: ['@crypwt/crypto', '@crypwt/shared'],
  outputFileTracingRoot: new URL('../..', import.meta.url).pathname,
  // The org activity page became the audit log.
  async redirects() {
    return [
      { source: '/orgs/:orgId/activity', destination: '/orgs/:orgId/audit', permanent: false },
    ];
  },
};

export default config;
