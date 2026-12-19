// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import { exec } from 'child_process';
import { NextRequest, NextResponse } from 'next/server';

// App Router route handler: `?host=` is interpolated into a shell command.
export async function GET(request: NextRequest) {
  const host = request.nextUrl.searchParams.get('host') ?? 'localhost';
  return new Promise<NextResponse>((resolve) => {
    exec(`echo pinging ${host}`, (err, stdout) => {
      resolve(NextResponse.json({ output: String(stdout || err) }));
    });
  });
}
