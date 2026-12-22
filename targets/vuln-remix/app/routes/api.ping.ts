// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import { exec } from 'child_process';

// `?host=` is interpolated into a shell command.
export async function loader({ request }: { request: Request }) {
  const url = new URL(request.url);
  const host = url.searchParams.get('host') ?? 'localhost';
  const output = await new Promise<string>((resolve) => {
    exec(`echo pinging ${host}`, (err, stdout) => resolve(String(stdout || err)));
  });
  return new Response(JSON.stringify({ output }), { headers: { 'content-type': 'application/json' } });
}
