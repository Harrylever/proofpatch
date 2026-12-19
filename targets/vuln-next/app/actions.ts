// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
'use server';

import { exec } from 'child_process';

// Server Action: the client calls this with an arbitrary string. Next.js invokes it with a
// build-generated Next-Action id, so proofpatch maps and triages it but cannot fire it over HTTP.
export async function runCommand(cmd: string) {
  return new Promise<string>((resolve) => {
    exec(`echo ${cmd}`, (_err, stdout) => resolve(String(stdout)));
  });
}
