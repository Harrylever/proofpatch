// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import type { NextApiRequest, NextApiResponse } from 'next';
import { exec } from 'child_process';

// Pages Router API route: the JSON body's `cmd` field runs in a shell.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'method not allowed' });
  const cmd = `${req.body?.cmd ?? 'echo ready'}`;
  exec(cmd, (err, stdout) => {
    res.status(200).json({ output: String(stdout || err) });
  });
}
