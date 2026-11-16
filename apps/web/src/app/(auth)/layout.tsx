import type { ReactNode } from 'react';

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-[340px] flex-col justify-center px-4 py-16">
      <p className="mb-8 text-[15px] font-bold tracking-tight">crypwt</p>
      {children}
    </main>
  );
}
