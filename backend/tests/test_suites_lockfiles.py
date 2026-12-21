import json
import shutil
from pathlib import Path

from proofpatch.suites.lockfiles import (
    LockParse, find_lockfiles, parse_lockfile, resolve_packages,
)

FIX = Path(__file__).parent / "fixtures" / "lockfiles"


def _tuples(name: str):
    parsed = parse_lockfile(FIX / name, FIX)
    assert parsed is not None and parsed.skipped_reason == ""
    return sorted((p.name, p.version, p.ecosystem, p.direct) for p in parsed.packages)


def test_unknown_file_returns_none(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("x")
    assert parse_lockfile(f, tmp_path) is None


def test_package_lock_strips_nested_paths_and_skips_non_registry():
    assert _tuples("package-lock.json") == sorted([
        ("express", "4.18.2", "npm", True),
        ("qs", "6.11.0", "npm", False),
        ("qs", "6.10.3", "npm", False),
        ("@babel/core", "7.22.5", "npm", True),
    ])
    parsed = parse_lockfile(FIX / "package-lock.json", FIX)
    assert len(parsed.skipped_entries) == 2
    assert all(p.lockfile == "package-lock.json" for p in parsed.packages)


def test_package_lock_v1_nested(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
            "g": {"version": "github:user/repo#abc"},
            "al": {"version": "npm:real@3.0.0"},
        }}))
    parsed = parse_lockfile(tmp_path / "package-lock.json", tmp_path)
    assert sorted((p.name, p.version, p.direct) for p in parsed.packages) == [
        ("a", "1.0.0", True), ("b", "2.0.0", False)]


def test_bun_lock():
    assert _tuples("bun.lock") == sorted([
        ("express", "4.18.2", "npm", True),
        ("qs", "6.11.0", "npm", False),
        ("@types/node", "20.4.2", "npm", True),
    ])


def test_bun_lockb_is_skipped_with_reason(tmp_path):
    (tmp_path / "bun.lockb").write_bytes(b"\x00bun")
    parsed = parse_lockfile(tmp_path / "bun.lockb", tmp_path)
    assert parsed == LockParse(
        "bun.lockb", [],
        "binary bun.lockb cannot be read without the bun toolchain; commit bun.lock")


def test_pnpm_lock():
    assert _tuples("pnpm-lock.yaml") == sorted([
        ("express", "4.18.2", "npm", True),
        ("qs", "6.11.0", "npm", False),
        ("@babel/core", "7.22.5", "npm", True),
    ])


def test_pnpm_lock_v9_keys(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n"
        "        specifier: ^1\n        version: 1.0.0\npackages:\n  a@1.0.0:\n    x: y\n"
        "  '@s/b@2.0.0':\n    x: y\n")
    parsed = parse_lockfile(tmp_path / "pnpm-lock.yaml", tmp_path)
    assert sorted((p.name, p.version, p.direct) for p in parsed.packages) == [
        ("@s/b", "2.0.0", False), ("a", "1.0.0", True)]


def test_requirements_txt():
    assert _tuples("requirements.txt") == sorted([
        ("requests", "2.31.0", "PyPI", True),
        ("urllib3", "1.26.5", "PyPI", True),
        ("flask-cors", "4.0.0", "PyPI", True),
    ])


def test_uv_lock_skips_project_itself():
    assert _tuples("uv.lock") == sorted([
        ("requests", "2.31.0", "PyPI", True),
        ("urllib3", "1.26.5", "PyPI", True),
    ])


def test_poetry_lock_not_direct(tmp_path):
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "idna"\nversion = "3.4"\n')
    parsed = parse_lockfile(tmp_path / "poetry.lock", tmp_path)
    assert [(p.name, p.version, p.direct) for p in parsed.packages] == [("idna", "3.4", False)]


def test_pipfile_lock(tmp_path):
    (tmp_path / "Pipfile.lock").write_text(json.dumps({
        "default": {"Django": {"version": "==4.2.1"}, "x": {"git": "https://x"}},
        "develop": {"pytest": {"version": "==7.0.0"}}}))
    parsed = parse_lockfile(tmp_path / "Pipfile.lock", tmp_path)
    assert sorted((p.name, p.version) for p in parsed.packages) == [
        ("django", "4.2.1"), ("pytest", "7.0.0")]


def test_composer_lock():
    assert _tuples("composer.lock") == sorted([
        ("laravel/framework", "10.10.0", "Packagist", False),
        ("guzzlehttp/guzzle", "7.5.0", "Packagist", False),
        ("phpunit/phpunit", "10.1.0", "Packagist", False),
    ])


def test_parse_error_becomes_skipped_reason(tmp_path):
    (tmp_path / "composer.lock").write_text("{not json")
    parsed = parse_lockfile(tmp_path / "composer.lock", tmp_path)
    assert parsed.packages == [] and parsed.skipped_reason


def test_resolve_dedupes_across_lockfiles(tmp_path):
    shutil.copy(FIX / "requirements.txt", tmp_path / "requirements.txt")
    shutil.copy(FIX / "uv.lock", tmp_path / "uv.lock")
    pkgs, parses = resolve_packages(tmp_path)
    keys = [(p.ecosystem, p.name, p.version) for p in pkgs]
    assert len(keys) == len(set(keys))
    assert keys.count(("PyPI", "requests", "2.31.0")) == 1
    assert len(parses) == 2


def test_resolve_cap_truncates(tmp_path):
    (tmp_path / "composer.lock").write_text(json.dumps({
        "packages": [{"name": f"v/p{i}", "version": "1.0.0"} for i in range(12)]}))
    pkgs, parses = resolve_packages(tmp_path, max_packages=5)
    assert len(pkgs) == 5
    assert parses[-1] == LockParse("", [], "package cap 5 reached")


def test_find_lockfiles_skips_node_modules_and_one_level(tmp_path):
    for rel in ("package-lock.json", "apps/web/package-lock.json",
                "services/api/requirements.txt", "requirements/dev.txt",
                "node_modules/x/package-lock.json", "vendor/composer.lock",
                ".git/bun.lock", "apps/web/deep/down/package-lock.json"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}")
    found = {p.relative_to(tmp_path).as_posix() for p in find_lockfiles(tmp_path)}
    assert found == {"package-lock.json", "apps/web/package-lock.json",
                     "services/api/requirements.txt", "requirements/dev.txt"}


def test_requirements_pathological_line_is_fast(tmp_path):
    import time
    (tmp_path / "requirements.txt").write_text(
        "a" + " " * 20000 + "x\n" + "b[x]" + " " * 20000 + "x\nok==1.0.0\n")
    t = time.perf_counter()
    parsed = parse_lockfile(tmp_path / "requirements.txt", tmp_path)
    assert time.perf_counter() - t < 1.0
    assert [(p.name, p.version) for p in parsed.packages] == [("ok", "1.0.0")]


def test_requirements_star_txt_variants_are_found_and_parsed(tmp_path):
    (tmp_path / "requirements-prod.txt").write_text("flask==2.0.1\n")
    (tmp_path / "requirements-dev.txt").write_text("pytest==7.0.0\n")
    (tmp_path / "requirements_test.txt").write_text("tox==4.0.0\n")
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    (tmp_path / "notrequirements.txt").write_text("x==1.0.0\n")
    (tmp_path / "requirements.in").write_text("y==1.0.0\n")
    found = [p.name for p in find_lockfiles(tmp_path)]
    assert sorted(found) == ["requirements-dev.txt", "requirements-prod.txt", "requirements.txt",
                             "requirements_test.txt"]
    assert len(found) == len(set(found))
    pkgs, _ = resolve_packages(tmp_path)
    assert sorted(p.name for p in pkgs) == ["flask", "pytest", "requests", "tox"]
    assert {p.lockfile for p in pkgs} == {"requirements-prod.txt", "requirements-dev.txt",
                                          "requirements_test.txt", "requirements.txt"}
