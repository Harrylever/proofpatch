#!/usr/bin/env node
// Runs the proofpatch binary for this platform, installed as an optional dependency
// (@proofpatch/cli-<os>-<arch>). PROOFPATCH_CLI_BIN overrides the binary path.
"use strict";
const { spawn } = require("node:child_process");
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

const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });
// Forward termination signals: a caller that kills only the shim must not leave the binary running.
const SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"];
const forward = (signal) => () => {
  if (child.pid) {
    try {
      child.kill(signal);
    } catch {}
  }
};
for (const signal of SIGNALS) process.on(signal, forward(signal));

child.on("error", (e) => {
  process.stderr.write(`proofpatch: could not run ${bin}: ${e.message}\n`);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  for (const s of SIGNALS) process.removeAllListeners(s);
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
