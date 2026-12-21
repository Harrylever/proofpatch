// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import { exec } from 'child_process';

// `?host=` is interpolated into a shell command.
export default defineEventHandler(async (event) => {
  const { host } = getQuery(event);
  const output = await new Promise<string>((resolve) => {
    exec(`echo pinging ${host ?? 'localhost'}`, (err, stdout) => resolve(String(stdout || err)));
  });
  return { output };
});
