// Tests for the npm wrapper shim: node --test cli/tests/npm-shim.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const shim = join(here, "..", "npm", "wrapper", "bin", "proofpatch.js");
const pkgPath = join(here, "..", "npm", "wrapper", "package.json");
const PLATFORMS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];

test("shim forwards arguments and the child's exit code via PROOFPATCH_CLI_BIN", () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-shim-"));
  const fake = join(dir, "fake-proofpatch");
  writeFileSync(fake, '#!/bin/sh\necho "args: $*"\nexit 7\n');
  chmodSync(fake, 0o755);
  try {
    const r = spawnSync(process.execPath, [shim, "--version", "extra"], {
      env: { ...process.env, PROOFPATCH_CLI_BIN: fake },
      encoding: "utf8",
    });
    assert.equal(r.status, 7, r.stderr);
    assert.match(r.stdout, /args: --version extra/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("shim without a platform package prints the supported platforms and exits 1", () => {
  const env = { ...process.env };
  delete env.PROOFPATCH_CLI_BIN;
  const r = spawnSync(process.execPath, [shim, "--version"], { env, encoding: "utf8" });
  assert.equal(r.status, 1);
  for (const p of PLATFORMS) assert.match(r.stderr, new RegExp(p.replace("-", "\\-")), r.stderr);
});

test("wrapper package.json declares the bin and the five platform packages at its version", () => {
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  assert.equal(pkg.name, "proofpatch");
  assert.equal(pkg.bin.proofpatch, "bin/proofpatch.js");
  assert.deepEqual(Object.keys(pkg.optionalDependencies).sort(), PLATFORMS.map((p) => `@proofpatch/cli-${p}`).sort());
  for (const [name, version] of Object.entries(pkg.optionalDependencies)) {
    assert.equal(version, pkg.version, `${name} version`);
  }
});

test("shim forwards SIGTERM to the native child", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-shim-signal-"));
  const pidfile = join(dir, "child.pid");
  const fake = join(dir, "fake-proofpatch");
  // exec keeps the PID: the native "binary" is sleep, which dies on SIGTERM with no handler.
  writeFileSync(fake, `#!/bin/sh\necho $$ > "${pidfile}"\nexec sleep 30\n`);
  chmodSync(fake, 0o755);
  let shimChild;
  let nativePid;
  try {
    shimChild = spawn(process.execPath, [shim, "--wait"], {
      env: { ...process.env, PROOFPATCH_CLI_BIN: fake },
      stdio: "ignore",
    });
    const exited = new Promise((resolve) => shimChild.once("exit", (code, signal) => resolve({ code, signal })));
    const start = Date.now();
    while (!existsSync(pidfile) || !readFileSync(pidfile, "utf8").trim()) {
      if (Date.now() - start > 5000) throw new Error("child did not start");
      await new Promise((r) => setTimeout(r, 50));
    }
    nativePid = Number(readFileSync(pidfile, "utf8").trim());
    shimChild.kill("SIGTERM");
    // Well under the fixture's 30 s lifetime: a no-op forward would leave sleep running and the shim waiting.
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("shim did not exit within 5 s")), 5000);
    });
    let code, signal;
    try {
      ({ code, signal } = await Promise.race([exited, timeout]));
    } finally {
      clearTimeout(timer);
    }
    assert.equal(code, null, "the shim should die by the forwarded signal, not exit normally");
    assert.equal(signal, "SIGTERM");
    let alive = true;
    try {
      process.kill(nativePid, 0);
    } catch (e) {
      if (e.code === "ESRCH") alive = false;
    }
    assert.equal(alive, false, "the native child survived the shim's SIGTERM");
  } finally {
    for (const pid of [nativePid, shimChild?.pid]) {
      if (!pid) continue;
      try {
        process.kill(pid, "SIGKILL");
      } catch {}
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
