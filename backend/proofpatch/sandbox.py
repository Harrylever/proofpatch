"""Step 5 (plain code): build the target from a copy of its source, run it under the sandbox
rules, fire a request plan from a probe container on the same internal network, collect evidence.

Sandbox rules: internal Docker network (no internet, nothing published to the host), memory
caps, read-only root filesystems with tmpfs scratch, all capabilities dropped, no new
privileges, pid limits, and a hard timeout on every probe. The source copy, not the user's
checkout, is what gets built, so the patch step can edit it freely.
"""
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

PROBE_IMG = "node:22-slim"
HARDEN = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256"]
PROBE_TIMEOUT_S = 60
# Public mode builds only prepared targets: FROM the image scripts/public_prepare.sh built, then
# COPY the source in. No RUN step executes and the build has no network.
OFFLINE_BUILD = os.environ.get("PUBLIC_MODE") == "1" or os.environ.get("SANDBOX_OFFLINE_BUILD") == "1"
COPY_SKIP = shutil.ignore_patterns("node_modules", ".git", ".next", "coverage", "dist")

DEFAULT_DOCKERFILE = """FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN {install}
COPY . .
USER node
CMD ["npm", "start"]
"""

# A repo with a build script (TypeScript starters, say) needs dev dependencies and a build
# before `npm start`, which usually runs the compiled output.
BUILD_DOCKERFILE = """FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN {install}
COPY . .
RUN npm run build
USER node
CMD ["npm", "start"]
"""


def _install_cmd(root: Path, dev: bool) -> str:
    """`npm ci` when the repo carries a lockfile (COPY package*.json already includes it), so the
    build is reproducible — falling back to `npm install`, because ci fails outright when the
    lockfile is out of sync with package.json, which quick projects often have."""
    flags = ("" if dev else " --omit=dev") + " --no-audit --no-fund"
    install = f"npm install{flags}"
    return f"npm ci{flags} || {install}" if (root / "package-lock.json").exists() else install


def default_dockerfile(root: Path) -> str:
    """The generic image for a Node repo without its own Dockerfile."""
    scripts = _pkg(root).get("scripts") or {}
    dev = bool(scripts.get("build"))
    template = BUILD_DOCKERFILE if dev else DEFAULT_DOCKERFILE
    return template.format(install=_install_cmd(root, dev))


class SandboxError(RuntimeError):
    pass


COPY_RE = re.compile(r"^(COPY|ADD)\s+(.+)$")


def missing_copy_sources(dockerfile: str, root: Path) -> list[str]:
    """COPY/ADD sources in the Dockerfile that do not exist in the build context. Skips flags,
    `--from` stages and variables. Catches a monorepo folder whose Dockerfile needs the repo root
    (workspace lockfiles, packages/, ...) before any docker build is attempted."""
    logical = re.sub(r"\\\s*\n", " ", dockerfile)  # join continuation lines
    missing: list[str] = []
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = COPY_RE.match(line)
        if not m:
            continue
        tokens = m.group(2).split()
        if any(t.startswith("--from=") or t == "--from" for t in tokens):
            continue  # copies from another stage or image, not from the build context
        paths = [t for t in tokens if not t.startswith("--")]
        for src in paths[:-1]:
            if src.startswith(("http://", "https://")) or "$" in src or src in {".", "./"}:
                continue
            pattern = src.lstrip("./")
            if not list(root.glob(pattern)):
                missing.append(src)
    return missing


@dataclass
class Service:
    name: str
    image: str
    alias: str
    args: list[str] = field(default_factory=list)
    ready_cmd: list[str] = field(default_factory=list)  # docker exec check, retried until it passes


@dataclass
class TargetSpec:
    """How to run one target. `notes` go to the exploit prompt (seeded accounts and the like)."""
    label: str
    port: int
    health_path: str = "/"
    env: dict[str, str] = field(default_factory=dict)
    cmd: list[str] = field(default_factory=list)  # empty: the image's own CMD
    services: list[Service] = field(default_factory=list)
    notes: str = ""
    prebuilt: dict | None = None  # {"image", "workdir", "user"}: copy the source onto a prepared image
    docker_env: dict | None = None  # Docker CLI settings for a remote host (a throwaway Railway sandbox)

    @property
    def base_url(self) -> str:
        return f"http://target:{self.port}"


MONGO = Service(
    name="mongo", image="mongo:4.4", alias="mongo",
    args=["--memory", "512m", *HARDEN, "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "CHOWN",
          "--cap-add", "DAC_OVERRIDE", "--read-only", "--tmpfs", "/data/db:uid=999,gid=999",
          "--tmpfs", "/data/configdb:uid=999,gid=999", "--tmpfs", "/tmp"],
    ready_cmd=["mongo", "--quiet", "--eval", "db.runCommand({ping:1}).ok"],
)


def _pkg(root: Path) -> dict:
    try:
        return json.loads((root / "package.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}


# A port wherever a Node app usually states one: `listen(4000)`, `PORT || 4100` (including
# `Number(process.env.PORT) || 4100`, `?? 4100` and a quoted default), or a config object
# (`port: 4500`, `const port = 4500`). `\bport\b` keeps dbPort and friends out of it.
PORT_RE = re.compile(
    r"""listen\(\s*['"]?(\d{4,5})['"]?
    |\bport\b\s*\)?\s*(?:\|\||\?\?)\s*['"]?(\d{4,5})['"]?
    |\bport\b['"]?\s*[:=]\s*['"]?(\d{4,5})['"]?
    """, re.IGNORECASE | re.VERBOSE)


def _first_port(text: str) -> int | None:
    """The app's own port: a listen() call outranks a PORT fallback, which outranks a config-style
    entry, so a database port declared earlier in the file cannot win by position."""
    for group in (1, 2, 3):
        for m in PORT_RE.finditer(text):
            if m.group(group):
                return int(m.group(group))
    return None


def _guess_port(root: Path) -> int:
    df = root / "Dockerfile"
    if df.exists() and (m := re.search(r"^EXPOSE\s+(\d+)", df.read_text(), re.M)):
        return int(m.group(1))
    for f in ("server.js", "app.js", "index.js", "bin/www", "server.ts", "app.ts", "index.ts",
              "main.ts", "src/server.ts", "src/app.ts", "src/index.ts", "src/main.ts",
              "src/config/env.ts", "src/config.ts", "src/config/env.js", "config.ts", "config.js"):
        p = root / f
        if p.exists() and (port := _first_port(p.read_text(errors="replace"))) is not None:
            return port
    return 3000


def detect_spec(root: Path) -> TargetSpec:
    """Known benchmark targets get a profile; anything else gets a generic Node profile."""
    pkg = _pkg(root)
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    if pkg.get("name") == "owasp-nodejs-goat":
        return TargetSpec(
            label="nodegoat", port=4000, health_path="/login",
            env={"MONGODB_URI": "mongodb://mongo:27017/nodegoat"},
            cmd=["sh", "-c", "node artifacts/db-reset.js && exec node server.js"],
            services=[MONGO],
            notes=("The database is seeded with NodeGoat's own data. Test account: userName=user1, "
                   "password=User1_123 (log in with POST /login as a form, which sets a session cookie "
                   "and redirects to /dashboard). Forms are urlencoded. Cookies carry over between steps."),
        )
    services, env = [], {}
    if "mongodb" in deps or "mongoose" in deps:
        services.append(MONGO)
        env = {k: "mongodb://mongo:27017/app" for k in ("MONGODB_URI", "MONGO_URL", "MONGO_URI", "DATABASE_URL")}
    port = _guess_port(root)
    env.setdefault("PORT", str(port))  # apps that read process.env.PORT listen where the probe looks
    return TargetSpec(label=pkg.get("name") or root.name, port=port, env=env, services=services,
                      health_path="/health" if "'/health'" in _read(root / "server.js") else "/")


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except OSError:
        return ""


def copy_source(root: Path, dest: Path) -> Path:
    """Copy the repo (without node_modules/.git) to where it can be built and later patched."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(root, dest, ignore=COPY_SKIP)
    return dest


def _docker(*args: str, timeout: int = 120, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **env} if env else None)
    if check and r.returncode != 0:
        raise SandboxError(f"docker {' '.join(args[:2])} failed: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


# The probe runs the plan step by step with a cookie jar, never follows redirects (so a login's
# Set-Cookie is kept), and prints one JSON line per step.
PROBE_JS = r"""
const plan = JSON.parse(process.env.PLAN);
const jar = {};
const cookie = () => Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
(async () => {
  for (const s of plan.steps) {
    const headers = {};  // lower-cased so a model's Content-Type can't duplicate ours
    for (const [k, v] of Object.entries(s.headers || {})) headers[k.toLowerCase()] = v;
    let body;
    if (s.body !== undefined && s.body !== null) {
      if (s.form && typeof s.body === 'object') {
        body = new URLSearchParams(s.body).toString();
        headers['content-type'] = 'application/x-www-form-urlencoded';
      } else if (typeof s.body === 'object') {
        body = JSON.stringify(s.body);
        headers['content-type'] = headers['content-type'] || 'application/json';
      } else body = String(s.body);
    }
    if (Object.keys(jar).length) headers.cookie = cookie();
    const out = { method: s.method || 'GET', path: s.path };
    try {
      const r = await fetch(plan.base + s.path, { method: out.method, headers, body, redirect: 'manual',
                                                  signal: AbortSignal.timeout(15000) });
      for (const c of r.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('=');
        jar[kv.slice(0, i).trim()] = kv.slice(i + 1).trim(); }
      out.status = r.status; out.location = r.headers.get('location');
      out.body = (await r.text()).slice(0, 1000000);  // full page: markers often sit below a long <head>
    } catch (e) { out.error = String(e && e.message || e); }
    console.log(JSON.stringify(out));
  }
})();
"""


class Sandbox:
    """Context manager: `with Sandbox(src_dir, spec) as sb: sb.fire(plan)`. Always torn down."""

    def __init__(self, src: Path, spec: TargetSpec, tag: str | None = None):
        self.src, self.spec = src, spec
        self.id = tag or uuid.uuid4().hex[:8]
        self.net = f"pp-net-{self.id}"
        self.app = f"pp-app-{self.id}"
        self.image = f"proofpatch/run:{spec.label.lower().replace('/', '-')[:40]}-{self.id}"
        self.containers: list[str] = []
        self.build_log = ""
        self.env = spec.docker_env

    def _d(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return _docker(*args, env=self.env, **kw)

    # lifecycle -------------------------------------------------------------------------------
    def build(self) -> None:
        pre = self.spec.prebuilt
        if pre:  # prepared target: no step of the repo's own Dockerfile runs
            df = self.src.parent / f"{self.src.name}.proofpatch.Dockerfile"
            df.write_text(f"FROM {pre['image']}\nCOPY --chown={pre['user']}:{pre['user']} . {pre['workdir']}\n"
                          f"USER {pre['user']}\n")
            args = ["build", "-q", "--network", "none", "-f", str(df), "-t", self.image, str(self.src)]
        elif OFFLINE_BUILD and not self.env:  # a throwaway remote sandbox may build anything
            raise SandboxError("this worker only builds prepared targets (see scripts/public_prepare.sh)")
        else:
            df_path = self.src / "Dockerfile"
            if not df_path.exists():
                df_path.write_text(default_dockerfile(self.src))
            # Fail fast, before docker: a folder URL inside a monorepo often has a Dockerfile that
            # copies files from the repository root (workspace lockfiles, packages/), which cannot
            # exist in a build context made of this folder alone.
            missing = missing_copy_sources(df_path.read_text(errors="replace"), self.src)
            if missing:
                raise SandboxError(
                    "the Dockerfile copies files that are not in this folder: "
                    + ", ".join(missing[:5])
                    + ". A folder URL inside a monorepo usually needs files from the repository root; "
                    "try the repository root or a standalone app")
            args = ["build", "-q", "-t", self.image, str(self.src)]
        r = self._d(*args, timeout=600, check=False)
        self.build_log = (r.stdout + r.stderr)[-2000:]
        if r.returncode != 0:
            hint = " (is this target prepared? run scripts/public_prepare.sh)" if pre else ""
            if not pre and "COPY failed" in self.build_log:
                hint += (". The Dockerfile copies files that are outside the folder being built — a folder "
                         "URL inside a monorepo often needs files from the repository root; try the "
                         "repository root or a standalone app")
            raise SandboxError(f"image build failed{hint}: {self.build_log[-400:]}")

    def up(self) -> "Sandbox":
        self.build()
        self._d("network", "create", "--internal", self.net)
        for svc in self.spec.services:
            name = f"pp-{svc.name}-{self.id}"
            self._d("run", "-d", "--name", name, "--network", self.net, "--network-alias", svc.alias,
                    *svc.args, svc.image)
            self.containers.append(name)
            if svc.ready_cmd:
                self._wait(lambda n=name, c=svc.ready_cmd: self._d("exec", n, *c, check=False, timeout=15).returncode == 0,
                           f"{svc.name} did not become ready")
        env = [a for k, v in self.spec.env.items() for a in ("-e", f"{k}={v}")]
        self._d("run", "-d", "--name", self.app, "--network", self.net, "--network-alias", "target",
                "--memory", "256m", *HARDEN, "--read-only", "--tmpfs", "/tmp", *env,
                self.image, *self.spec.cmd)
        self.containers.append(self.app)
        self._wait_healthy()
        return self

    def _wait_healthy(self) -> None:
        health = {"base": self.spec.base_url, "steps": [{"method": "GET", "path": self.spec.health_path}]}
        self._wait(lambda: any("status" in s for s in self._probe(health, timeout=20)),
                   "target did not answer its health check")

    def down(self) -> None:
        for c in reversed(self.containers):
            self._d("rm", "-f", c, check=False)
        self.containers.clear()
        self._d("network", "rm", self.net, check=False)
        self._d("rmi", "-f", self.image, check=False)

    def __enter__(self) -> "Sandbox":
        try:
            return self.up()
        except Exception:
            self.down()
            raise

    def __exit__(self, *exc) -> None:
        self.down()

    # use ---------------------------------------------------------------------------------------
    def fresh(self) -> "Sandbox":
        """A new sandbox of the same target, for a baseline check: no state the attack left behind."""
        return Sandbox(self.src, self.spec)

    def fire(self, steps: list[dict]) -> list[dict]:
        return self._probe({"base": self.spec.base_url, "steps": steps})

    def restart(self) -> None:
        self._d("start", self.app)
        self._wait_healthy()

    def logs(self, tail: int = 60) -> str:
        r = self._d("logs", "--tail", str(tail), self.app, check=False)
        return (r.stdout + r.stderr)[-4000:]

    def running(self) -> bool:
        r = self._d("inspect", "-f", "{{.State.Running}}", self.app, check=False)
        return r.stdout.strip() == "true"

    # internals ---------------------------------------------------------------------------------
    def _probe(self, plan: dict, timeout: int = PROBE_TIMEOUT_S) -> list[dict]:
        try:
            r = subprocess.run(
                ["docker", "run", "--rm", "--network", self.net, "--memory", "128m", *HARDEN, "--read-only",
                 "-e", "PLAN=" + json.dumps(plan), PROBE_IMG, "node", "-e", PROBE_JS],
                capture_output=True, text=True, timeout=timeout, env={**os.environ, **self.env} if self.env else None)
        except subprocess.TimeoutExpired:
            return [{"error": f"probe timed out after {timeout}s"}]
        out = []
        for line in r.stdout.splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        if not out and r.returncode != 0:
            out.append({"error": r.stderr.strip()[-300:]})
        return out

    @staticmethod
    def _wait(ok, msg: str, seconds: int = 60) -> None:
        end = time.time() + seconds
        while time.time() < end:
            if ok():
                return
            time.sleep(1)
        raise SandboxError(msg)
