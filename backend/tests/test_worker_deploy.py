"""Deploy safety: the restart waits for a running visitor run, and the deploy waits for CI tests."""
import os
import re
import stat
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
BUSY = '{"ok":true,"public":true,"sandbox":true,"busy":"run-42","remote_sandbox":true}'
IDLE = '{"ok":true,"public":true,"sandbox":true,"busy":null,"remote_sandbox":true}'


def stubs(tmp_path, responses):
    """Fake curl/pkill/sleep/setsid on PATH so railway_worker.sh can be run offline."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "curl.txt").write_text("\n".join(responses) + "\n")
    (bin_dir / "curl").write_text(
        "#!/usr/bin/env bash\n"
        'n=$(cat "$CURL_COUNT" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$CURL_COUNT"\n'
        'line=$(sed -n "${n}p" "$CURL_FILE"); [ -z "$line" ] && line=$(tail -n 1 "$CURL_FILE")\n'
        '[ "$line" = "FAIL" ] && exit 7\n'
        'printf "%s" "$line"\n')
    (bin_dir / "pkill").write_text('#!/usr/bin/env bash\necho pkill >> "$CALL_LOG"\n')
    (bin_dir / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    (bin_dir / "setsid").write_text("#!/usr/bin/env bash\nexit 0\n")
    for f in bin_dir.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "CURL_FILE": str(tmp_path / "curl.txt"),
           "CURL_COUNT": str(tmp_path / "curl.count"), "CALL_LOG": str(tmp_path / "calls.log")}
    return env


def calls(tmp_path):
    p = tmp_path / "calls.log"
    return p.read_text().split() if p.exists() else []


def test_restart_waits_for_a_running_visitor_run_to_finish(tmp_path):
    env = stubs(tmp_path, [BUSY, IDLE]) | {"WAIT_FOR_IDLE_S": "60"}
    r = subprocess.run(["bash", str(ROOT / "scripts" / "railway_worker.sh")], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert "waiting for run run-42" in r.stdout
    assert calls(tmp_path) == ["pkill"]  # stopped only after /health reported busy: null


def test_restart_gives_up_without_killing_a_run_that_never_finishes(tmp_path):
    env = stubs(tmp_path, [BUSY]) | {"WAIT_FOR_IDLE_S": "0"}
    r = subprocess.run(["bash", str(ROOT / "scripts" / "railway_worker.sh")], env=env, capture_output=True, text=True, check=False)
    assert r.returncode != 0
    assert "run-42" in r.stderr and "not restarting" in r.stderr
    assert calls(tmp_path) == []


def test_restart_proceeds_when_the_worker_is_not_answering(tmp_path):
    env = stubs(tmp_path, ["FAIL"]) | {"WAIT_FOR_IDLE_S": "60"}
    r = subprocess.run(["bash", str(ROOT / "scripts" / "railway_worker.sh")], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert calls(tmp_path) == ["pkill"]


def load_workflow(name):
    d = yaml.safe_load((WORKFLOWS / name).read_text())
    return d, (d.get("on") if "on" in d else d.get(True))


def test_ci_runs_backend_tests_and_frontend_build_on_pull_requests():
    d, on = load_workflow("ci.yml")
    assert "pull_request" in on and "workflow_call" in on
    jobs = d["jobs"]
    backend = yaml.safe_dump(jobs["backend"])
    frontend = yaml.safe_dump(jobs["frontend"])
    assert "uv run pytest" in backend
    assert "bun run lint" in frontend and "bun run build" in frontend


def test_deploy_waits_for_the_ci_tests_and_for_an_idle_worker():
    d, on = load_workflow("deploy-worker.yml")
    assert "main" in on["push"]["branches"]
    jobs = d["jobs"]
    assert jobs["test"]["uses"] == "./.github/workflows/ci.yml"
    assert "test" in jobs["update"]["needs"]
    steps = jobs["update"]["steps"]
    names = [s.get("name", "") for s in steps]
    wait = next(i for i, s in enumerate(steps) if "wait" in s.get("name", "").lower())
    exec_step = next(i for i, s in enumerate(steps) if "worker_update.sh" in str(s.get("run", "")))
    assert wait < exec_step, names
    assert "/health" in steps[wait]["run"] and "busy" in steps[wait]["run"]


def test_deploy_exec_timeout_covers_its_own_idle_wait_and_the_prepare_time():
    # the exec command can be cut off mid-update if its timeout is shorter than the restart wait:
    # files are reset on disk while the old worker keeps running from memory
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    run = next(str(s.get("run", "")) for s in steps if "worker_update.sh" in str(s.get("run", "")))
    timeout = int(re.search(r"--timeout\s+(\d+)", run).group(1))
    wait = int(re.search(r"WAIT_FOR_IDLE_S=(\d+)", run).group(1))
    assert timeout >= wait + 600, (timeout, wait)  # prepare (npm ci, docker builds) + restart + health wait


def test_deploy_drains_the_worker_before_touching_the_checkout():
    # the drain flag must be set before git reset/public_prepare, and removed when the update ends
    d, _ = load_workflow("deploy-worker.yml")
    run = next(str(s.get("run", "")) for s in d["jobs"]["update"]["steps"]
               if "worker_update.sh" in str(s.get("run", "")))
    drain_at = run.find("echo deploy > \"$DRAIN_FILE\"")
    reset_at = min(run.find("git reset"), run.find("git clone"))
    trap_at = run.find('trap "rm -f $DRAIN_FILE" EXIT')
    assert 0 <= drain_at < reset_at, "drain before the checkout changes"
    assert trap_at != -1 and trap_at < drain_at, "the flag is removed even if the update fails"
    script = (ROOT / "scripts" / "worker_update.sh").read_text()
    assert script.find("echo \"deploy") < script.find("git -C \"$REPO\" fetch")
    assert 'trap \'rm -f "$DRAIN_FILE"\' EXIT' in script
def test_ci_pins_the_bun_version_instead_of_latest():
    d, _ = load_workflow("ci.yml")
    steps = d["jobs"]["frontend"]["steps"]
    setup = next(s for s in steps if "setup-bun" in str(s.get("uses", "")))
    version = str(setup["with"]["bun-version"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), version


def test_deploy_drains_before_waiting_and_clears_the_flag_when_it_gives_up():
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    wait = next(str(s.get("run", "")) for s in steps if "Drain the worker" in str(s.get("name", "")))
    assert "echo deploy > /root/.draining" in wait          # no new runs while the deploy waits
    assert "rm -f /root/.draining" in wait                  # the worker takes runs again on give-up
    assert "::error::" in wait


def test_a_failed_update_is_retried_and_says_to_re_run_deploy_worker():
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    run = next(str(s.get("run", "")) for s in steps if "worker_update.sh" in str(s.get("run", "")))
    assert "for attempt in 1 2 3" in run                   # a busy worker gets more than one try
    assert "re-run deploy worker" in run.lower()


def test_deploy_only_triggers_on_worker_relevant_paths():
    d, on = load_workflow("deploy-worker.yml")
    paths = set(on["push"]["paths"])
    assert {"backend/**", "scripts/**", "targets/**"} <= paths
    assert ".github/workflows/deploy-worker.yml" in paths  # its own changes redeploy it


def test_run_limits_can_be_tuned_by_repo_variables():
    d, _ = load_workflow("deploy-worker.yml")
    job = d["jobs"]["update"]
    assert job["env"]["RUNS_PER_HOUR"] == "${{ vars.RUNS_PER_HOUR || '5' }}"
    assert job["env"]["FULL_RUNS_PER_HOUR"] == "${{ vars.FULL_RUNS_PER_HOUR || '2' }}"
    assert job["env"]["FULL_RUNS_PER_DAY"] == "${{ vars.FULL_RUNS_PER_DAY || '30' }}"
    run = next(str(s.get("run", "")) for s in job["steps"] if "worker_update.sh" in str(s.get("run", "")))
    # the values must be substituted on the runner and baked into the sandbox command: inside the
    # sandbox they are unset, so a remote `${RUNS_PER_HOUR:-5}` silently gave the default
    assert job["env"]["GUARD_CHECKS_PER_HOUR"] == "${{ vars.GUARD_CHECKS_PER_HOUR || '6' }}"
    assert job["env"]["GUARD_CHECKS_PER_DAY"] == "${{ vars.GUARD_CHECKS_PER_DAY || '40' }}"
    assert ('CMD="export RUNS_PER_HOUR=$RUNS_PER_HOUR FULL_RUNS_PER_HOUR=$FULL_RUNS_PER_HOUR '
            'FULL_RUNS_PER_DAY=$FULL_RUNS_PER_DAY GUARD_CHECKS_PER_HOUR=$GUARD_CHECKS_PER_HOUR '
            'GUARD_CHECKS_PER_DAY=$GUARD_CHECKS_PER_DAY; $CMD"') in run
    assert 'export RUNS_PER_HOUR="${RUNS_PER_HOUR:-5}"' not in run
    assert 'export FULL_RUNS_PER_HOUR="${FULL_RUNS_PER_HOUR:-2}"' not in run


def test_every_limit_variable_is_validated_before_the_worker_is_drained():
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    validate = next(str(s.get("run", "")) for s in steps if "*[!0-9]*" in str(s.get("run", "")))
    for name in ("RUNS_PER_HOUR", "FULL_RUNS_PER_HOUR", "FULL_RUNS_PER_DAY"):
        assert name in validate, name


def test_invalid_limit_is_rejected_before_the_worker_is_drained():
    # validating after the drain would leave the running worker refusing runs (503) for good
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    validate = next(i for i, s in enumerate(steps) if "*[!0-9]*" in str(s.get("run", "")))
    drain = next(i for i, s in enumerate(steps) if "Drain the worker" in str(s.get("name", "")))
    assert validate < drain, [s.get("name") for s in steps]
    update_run = next(str(s.get("run", "")) for s in steps if "worker_update.sh" in str(s.get("run", "")))
    assert "*[!0-9]*" not in update_run


def test_a_failed_deploy_clears_the_drain_flag():
    # if a step fails after the drain, the worker must not stay unavailable
    d, _ = load_workflow("deploy-worker.yml")
    steps = d["jobs"]["update"]["steps"]
    cleanup = next(s for s in steps if "drain flag" in str(s.get("name", "")).lower() and "failed" in str(s.get("name", "")).lower())
    assert cleanup.get("if") == "failure()"
    assert "rm -f /root/.draining" in cleanup["run"]


def test_deploy_health_check_expects_the_python_prepared_targets():
    from proofpatch import targets
    d, _ = load_workflow("deploy-worker.yml")
    run = next(str(s.get("run", "")) for s in d["jobs"]["update"]["steps"] if "full_sources" in str(s.get("run", "")))
    for t in targets.ALLOWED:
        assert t.key.lower() in run.lower(), t.key  # NodeGoat is spelled from its repo URL


def test_every_deploy_shell_step_is_valid_bash():
    """A stray `;;` or similar in a run block only shows up when the deploy runs; check them here."""
    d, _ = load_workflow("deploy-worker.yml")
    for job in d["jobs"].values():
        for step in job.get("steps", []):
            run = step.get("run")
            if not run:
                continue
            r = subprocess.run(["bash", "-n"], input=str(run), capture_output=True, text=True)
            assert r.returncode == 0, f"{step.get('name')}: {r.stderr}"


def test_guard_secrets_are_guard_prefixed_and_the_drain_waits_for_guard_checks():
    d, _ = load_workflow("deploy-worker.yml")
    job = d["jobs"]["update"]
    guard = next(s for s in job["steps"] if s.get("name") == "Write PR Guard settings to the worker sandbox")
    assert guard["env"]["GUARD_APP_KEY"] == "${{ secrets.GUARD_APP_PRIVATE_KEY }}"
    assert guard["env"]["GUARD_WEBHOOK_SECRET"] == "${{ secrets.GUARD_WEBHOOK_SECRET }}"
    assert guard["env"]["GUARD_APP_ID"] == "${{ vars.GUARD_APP_ID || '6327833' }}"
    assert "GITHUB_APP_ID" not in guard["env"] and "GITHUB_APP_PRIVATE_KEY" not in guard["env"]
    drain = next(s for s in job["steps"] if s.get("name", "").startswith("Drain the worker"))
    assert "guard_busy" in drain["run"]
    health = next(s for s in job["steps"] if s.get("name") == "Check the worker health")
    assert health["env"]["GUARD_EXPECTED"] == "${{ steps.guard.outputs.expected }}"
    assert 'h.get("guard")' in health["run"]
