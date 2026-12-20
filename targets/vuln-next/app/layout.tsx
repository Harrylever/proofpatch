// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
export const metadata = { title: 'vuln-next' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
