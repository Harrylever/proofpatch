#!/usr/bin/env node
// Assemble the npm packages from a built binary:
//   node cli/npm/build.mjs --binary <path> [--platform <darwin-arm64|...>]
// Writes cli/npm/dist/proofpatch (wrapper) and cli/npm/dist/@proofpatch/cli-<platform>.
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PLATFORMS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"];
const here = dirname(fileURLToPath(import.meta.url));
const cliDir = resolve(here, "..");
const args = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

const version = readFileSync(join(cliDir, "Cargo.toml"), "utf8").match(/^version = "([^"]+)"/m)?.[1];
if (!version) throw new Error("could not read version from cli/Cargo.toml");
const platform = arg("--platform", `${process.platform}-${process.arch}`);
const hostExe = process.platform === "win32" ? "proofpatch.exe" : "proofpatch";
const binary = arg("--binary", join(cliDir, "target", "release", hostExe));
if (!PLATFORMS.includes(platform)) {
  throw new Error(`unsupported platform ${platform}; expected one of ${PLATFORMS.join(", ")}`);
}
const [os, cpu] = platform.split("-");
const exe = os === "win32" ? "proofpatch.exe" : "proofpatch";
const dist = join(here, "dist");
const repository = { type: "git", url: "git+https://github.com/Harrylever/proofpatch.git", directory: "cli" };

const platDir = join(dist, "@proofpatch", `cli-${platform}`);
rmSync(platDir, { recursive: true, force: true });
mkdirSync(platDir, { recursive: true });
copyFileSync(binary, join(platDir, exe));
if (exe === "proofpatch") chmodSync(join(platDir, exe), 0o755);
writeFileSync(
  join(platDir, "package.json"),
  JSON.stringify(
    {
      name: `@proofpatch/cli-${platform}`,
      version,
      description: `proofpatch CLI binary for ${platform}`,
      os: [os],
      cpu: [cpu],
      files: [exe],
      license: "MIT",
      repository,
    },
    null,
    2,
  ) + "\n",
);

const wrapperSrc = join(here, "wrapper");
const wrapperDir = join(dist, "proofpatch");
rmSync(wrapperDir, { recursive: true, force: true });
mkdirSync(join(wrapperDir, "bin"), { recursive: true });
copyFileSync(join(wrapperSrc, "bin", "proofpatch.js"), join(wrapperDir, "bin", "proofpatch.js"));
chmodSync(join(wrapperDir, "bin", "proofpatch.js"), 0o755);
const pkg = JSON.parse(readFileSync(join(wrapperSrc, "package.json"), "utf8"));
pkg.version = version;
pkg.optionalDependencies = Object.fromEntries(PLATFORMS.map((p) => [`@proofpatch/cli-${p}`, version]));
writeFileSync(join(wrapperDir, "package.json"), JSON.stringify(pkg, null, 2) + "\n");

console.log(`built ${wrapperDir} and ${platDir} (v${version}, binary ${binary})`);
