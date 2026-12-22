#!/usr/bin/env node
// Runs the proofpatch binary for this platform, installed as an optional dependency
// (@proofpatch/cli-<os>-<arch>). PROOFPATCH_CLI_BIN overrides the binary path.
"use strict";
const { spawnSync } = require("node:child_process");
const { existsSync } = require("node:fs");
const { join } = require("node:path");

const PLATFORMS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];

function binaryPath() {
  if (process.env.PROOFPATCH_CLI_BIN) return process.env.PROOFPATCH_CLI_BIN;
  const platform = `${process.platform}-${process.arch}`;
  if (!PLATFORMS.includes(platform)) return null;
  const exe = process.platform === "win32" ? "proofpatch.exe" : "proofpatch";
  try {
    const pkgJson = require.resolve(`@proofpatch/cli-${platform}/package.json`);
    const bin = join(pkgJson, "..", exe);
    return existsSync(bin) ? bin : null;
  } catch {
    return null;
  }
}

const bin = binaryPath();
if (!bin) {
  process.stderr.write(
    `proofpatch: no binary for ${process.platform}-${process.arch}. ` +
      `Supported platforms: ${PLATFORMS.join(", ")}.\n` +
      "If this install used --no-optional, reinstall without it.\n",
  );
  process.exit(1);
}

const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  process.stderr.write(`proofpatch: could not run ${bin}: ${result.error.message}\n`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
