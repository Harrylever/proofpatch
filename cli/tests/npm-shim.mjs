// Tests for the npm wrapper shim: node --test cli/tests/npm-shim.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
