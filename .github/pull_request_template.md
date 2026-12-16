## What and why

<!-- One or two sentences: what this changes and why. Link the issue ("Closes #N") if there is one. -->

## What changed

<!-- Bullet points, briefly. -->

## How it was tested

<!-- Check what you ran and paste the interesting output or run evidence. -->

- [ ] `cd backend && uv run pytest`
- [ ] `cd frontend && bun run lint`
- [ ] `cd frontend && bun run build`
- [ ] Manual run (page, worker, or CLI) — evidence pasted below

<details>
<summary>Test output / run evidence</summary>

<!-- Paste output here. Redact the Fireworks API key and anything else secret. -->

</details>

## Checklist

- [ ] No secrets or `.env` files committed (the Fireworks API key stays out of commits, logs and output)
- [ ] Sandbox rules unchanged — or, if this PR touches them, the change and why are explained above
- [ ] If this PR touches patch logic: patches still apply to source files only, never `Dockerfile` or `package.json`
- [ ] README updated for user-visible changes (Build log line if appropriate)
