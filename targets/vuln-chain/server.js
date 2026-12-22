// DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
// Two medium flaws that compose into one critical result:
//   GET /go?url=...       open redirect (CWE-601) to any destination
//   GET /preview?url=...  SSRF (CWE-918) limited to paths on this site
// Neither alone leaves the site; together /preview fetches /go, which redirects off-site.
const express = require('express');

const app = express();
app.use(express.json());

app.get('/health', (_req, res) => res.json({ ok: true }));

app.get('/go', (req, res) => {
  res.redirect(req.query.url);
});

app.get('/preview', async (req, res) => {
  const url = String(req.query.url || '');
  if (!url.startsWith('/')) return res.status(400).json({ error: 'only site paths' });
  try {
    const r = await fetch(`http://127.0.0.1:3000${url}`);
    res.type('text/plain').send(await r.text());
  } catch (e) {
    res.status(502).json({ error: String(e.message) });
  }
});

app.listen(3000, '0.0.0.0', () => console.log('target listening on 3000'));
