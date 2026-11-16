import type { NextConfig } from 'next';

const config: NextConfig = {
  output: 'standalone',
  poweredByHeader: false,
  reactStrictMode: true,
  // Workspace packages ship TypeScript source.
  transpilePackages: ['@crypwt/crypto', '@crypwt/shared'],
  outputFileTracingRoot: new URL('../..', import.meta.url).pathname,
};

export default config;
