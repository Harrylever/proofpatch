"""Targets the public worker may run in the Docker sandbox.

Each is a fixed repo at a pinned commit, prepared on the server ahead of time by
scripts/public_prepare.sh, which builds its image once (dependencies included) and tags it
proofpatch/cache:<key>. A public run starts from that image and only copies the source files
(original or patched) in: no step of the repo's Dockerfile runs, and the build has no network.
A target that serves compiled output (Next.js) also runs its fixed `compile` command, offline.
Anything else runs in reasoning mode only, so no visitor's code is ever built or run.
"""
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import REPO_ROOT


@dataclass(frozen=True)
class AllowedTarget:
    key: str
    label: str
    urls: tuple[str, ...]  # the GitHub URLs a visitor may paste for it
    path: Path             # the prepared copy on the server
    workdir: str           # where the image keeps the app's source
    user: str = "node"     # who the app runs as
    chown: str = ""        # user:group for COPY --chown (defaults to user:user)
    commit: str = ""       # pinned commit, for targets cloned by the prepare script
    compile: str = ""      # run (offline, as `user`) after the source is copied in: for apps that
                           # serve a build output, so a patched source is what runs

    @property
    def image(self) -> str:
        return f"proofpatch/cache:{self.key}"

    def prebuilt(self) -> dict:
        out = {"image": self.image, "workdir": self.workdir, "user": self.user}
        if self.chown:
            out["chown"] = self.chown
        if self.compile:
            out["compile"] = self.compile
        return out


ALLOWED: tuple[AllowedTarget, ...] = (
    AllowedTarget(
        key="vuln-express", label="Demo app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express",),
        path=REPO_ROOT / "targets" / "vuln-express", workdir="/app",
    ),
    AllowedTarget(
        key="vuln-nest", label="NestJS app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nest",),
        path=REPO_ROOT / "targets" / "vuln-nest", workdir="/app",
    ),
    AllowedTarget(
        key="vuln-fastify", label="Fastify app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastify",),
        path=REPO_ROOT / "targets" / "vuln-fastify", workdir="/app",
    ),
    AllowedTarget(
        key="vuln-hono", label="Hono app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-hono",),
        path=REPO_ROOT / "targets" / "vuln-hono", workdir="/app",
    ),
    AllowedTarget(
        key="vuln-go-nethttp", label="Go net/http app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-go-nethttp",),
        path=REPO_ROOT / "targets" / "vuln-go-nethttp", workdir="/app",
        user="65534", chown="65534:65534",
        compile="GOPROXY=off GOCACHE=/tmp/gocache CGO_ENABLED=0 GOTOOLCHAIN=local go build -o /app/server .",  # rebuild the binary from the copied source, offline, as 65534
    ),
    AllowedTarget(
        key="vuln-go-gin", label="Go Gin app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-go-gin",),
        path=REPO_ROOT / "targets" / "vuln-go-gin", workdir="/app",
        user="65534", chown="65534:65534",
        compile="GOPROXY=off GOCACHE=/tmp/gocache CGO_ENABLED=0 GOTOOLCHAIN=local go build -o /app/server .",  # rebuild the binary from the copied source, offline, as 65534
    ),
    AllowedTarget(
        key="vuln-fastapi", label="FastAPI app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi",),
        path=REPO_ROOT / "targets" / "vuln-fastapi", workdir="/app",
        user="65534", chown="65534:65534",
    ),
    AllowedTarget(
        key="vuln-flask", label="Flask app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-flask",),
        path=REPO_ROOT / "targets" / "vuln-flask", workdir="/app",
        user="65534", chown="65534:65534",
    ),
    AllowedTarget(
        key="vuln-next", label="Next.js app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-next",),
        path=REPO_ROOT / "targets" / "vuln-next", workdir="/app",
        compile="node_modules/.bin/next build",  # `next start` serves .next/, not the source
    ),
    AllowedTarget(
        key="vuln-remix", label="Remix app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-remix",),
        path=REPO_ROOT / "targets" / "vuln-remix", workdir="/app",
        compile="node_modules/.bin/remix vite:build",
    ),
    AllowedTarget(
        key="vuln-sveltekit", label="SvelteKit app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-sveltekit",),
        path=REPO_ROOT / "targets" / "vuln-sveltekit", workdir="/app",
        compile="node_modules/.bin/vite build",
    ),
    AllowedTarget(
        key="vuln-nuxt", label="Nuxt app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nuxt",),
        path=REPO_ROOT / "targets" / "vuln-nuxt", workdir="/app",
        compile="NUXT_TELEMETRY_DISABLED=1 node_modules/.bin/nuxt build",
    ),
    AllowedTarget(
        key="vuln-django", label="Django app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-django",),
        path=REPO_ROOT / "targets" / "vuln-django", workdir="/app",
        user="65534", chown="65534:65534",
    ),
    AllowedTarget(
        key="vuln-laravel", label="Laravel app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-laravel",),
        path=REPO_ROOT / "targets" / "vuln-laravel", workdir="/app",
        user="65534", chown="65534:65534",
    ),
    AllowedTarget(
        key="vuln-chain", label="Chain app",
        urls=("https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-chain",),
        path=REPO_ROOT / "targets" / "vuln-chain", workdir="/app",
    ),
    AllowedTarget(
        key="nodegoat", label="OWASP NodeGoat",
        urls=("https://github.com/OWASP/NodeGoat",),
        path=REPO_ROOT / "workdir" / "nodegoat", workdir="/home/node/app",
        commit="c5cb68a7084e4ae7dcc60e6a98768720a81841e8",
    ),
)


def normalize(url: str) -> str:
    """Compare GitHub URLs loosely: case, a trailing slash and a .git suffix don't matter."""
    u = url.strip().rstrip("/").lower()
    return u[:-4] if u.endswith(".git") else u


def match(url: str) -> AllowedTarget | None:
    n = normalize(url)
    return next((t for t in ALLOWED if n in {normalize(u) for u in t.urls}), None)


def image_ready(t: AllowedTarget) -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", t.image], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ready(t: AllowedTarget) -> bool:
    """Prepared on this server: the source is there and its image is built."""
    manifest = any((t.path / name).is_file()
                   for name in ("package.json", "requirements.txt", "pyproject.toml", "composer.json",
                                "go.mod"))
    return manifest and image_ready(t)
