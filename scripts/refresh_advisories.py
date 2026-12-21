#!/usr/bin/env python3
"""Refresh the checked-in OSV snapshot for the lockfiles in a repo: refresh_advisories.py <repo-dir>.

Every queried package gets an entry (``[]`` = checked, no advisory), so a scan can tell "clean" from
"never checked". Packages the snapshot lacks are looked up live at scan time unless OSV_OFFLINE=1."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from proofpatch.suites import lockfiles, osv  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: refresh_advisories.py <repo-dir>", file=sys.stderr)
        return 2
    packages, _parses = lockfiles.resolve_packages(Path(sys.argv[1]))
    if not packages:
        print("no lockfile packages found; snapshot unchanged")
        return 0
    try:
        snap = osv.refresh(packages, osv.SNAPSHOT_PATH)
    except osv.OsvError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    n = sum(1 for p in packages if osv.advisories_for(p, snap))
    clean = sum(1 for v in snap["entries"].values() if v == [])
    covered = sum(1 for p in packages if osv.key(p.ecosystem, p.name, p.version) in snap["entries"])
    print(f"checked {covered} of {len(packages)} packages ({len(packages) - covered} skipped: "
          f"unsupported version); {n} with active advisories; "
          f"{len(snap['entries'])} snapshot entries ({clean} clean)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
