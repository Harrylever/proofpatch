"""refire(): works / blocked / inconclusive, and the payload variants."""
from proofpatch.refire import refire

PLAN = {"steps": [{"method": "POST", "path": "/login", "headers": {}, "body": {"u": "' OR 1=1 --"}, "form": False}],
        "marker": "admin"}
VARIANT = {"name": "sql-variant-1", "steps": [{"method": "POST", "path": "/login", "headers": {},
                                               "body": {"u": "' OR '1'='1"}, "form": False}],
           "marker": "admin"}


class FakeSandbox:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.fired = []

    def fire(self, steps):
        self.fired.append(steps)
        return self.answers.pop(0)

    def canary_log(self):
        return ""


def ok(body, status=200):
    return [{"status": status, "body": body}]


def test_marker_in_response_means_it_still_works():
    sb = FakeSandbox(ok("logged in as admin"))
    out = refire(sb, PLAN, "sql", [VARIANT])
    assert out["works"] is True and out["complete"] is True
    assert out["variants"] == []  # no need to try variants when the main payload works
    assert len(sb.fired) == 1


def test_answered_without_marker_means_blocked_and_variants_are_fired():
    sb = FakeSandbox(ok("invalid credentials", 401), ok("invalid credentials", 401))
    out = refire(sb, PLAN, "sql", [VARIANT])
    assert out["works"] is False and out["complete"] is True
    assert [v["blocked"] for v in out["variants"]] == [True]
    assert out["variants"][0]["steps"] == VARIANT["steps"]
    assert len(sb.fired) == 2


def test_a_working_variant_is_reported_as_found():
    sb = FakeSandbox(ok("invalid", 401), ok("hello admin"))
    out = refire(sb, PLAN, "sql", [VARIANT])
    assert out["works"] is False  # the main payload is still blocked; the variant is the evidence
    assert out["variants"][0]["found"] is True and out["variants"][0]["blocked"] is False


def test_probe_error_is_inconclusive_not_blocked():
    sb = FakeSandbox([{"error": "probe timed out after 30s"}])
    out = refire(sb, PLAN, "sql", [VARIANT])
    assert out["works"] is None and out["complete"] is False
    assert out["variants"] == []  # nothing conclusive to compare variants against
    assert len(sb.fired) == 1


def test_a_404_that_answered_is_blocked_not_inconclusive():
    # the route is gone on this branch: the exploit does not work there
    sb = FakeSandbox(ok("Cannot POST /login", 404), ok("Cannot POST /login", 404))
    out = refire(sb, PLAN, "sql", [VARIANT])
    assert out["works"] is False and out["complete"] is True


def test_incomplete_steps_are_inconclusive():
    plan = {"steps": [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/b"}], "marker": "x"}
    sb = FakeSandbox([{"status": 200, "body": "nothing"}])  # second step never answered
    out = refire(sb, plan, "sql")
    assert out["works"] is None


def test_after_main_runs_between_the_main_replay_and_the_variants():
    seq = []

    class Recording(FakeSandbox):
        def fire(self, steps):
            body = steps[0]["body"]["u"]
            seq.append("main" if body == "' OR 1=1 --" else "variant")
            return super().fire(steps)

    sb = Recording(ok("invalid", 401), ok("invalid", 401))
    out = refire(sb, PLAN, "sql", [VARIANT], after_main=lambda: seq.append("normal-use"))
    assert seq == ["main", "normal-use", "variant"]
    assert out["raw"][0]["body"] == "invalid"  # untrimmed copy kept for summaries
    assert out["responses"][0]["body"] == "invalid"


def test_after_main_runs_even_when_the_exploit_still_works():
    seq = []
    sb = FakeSandbox(ok("logged in as admin"))
    out = refire(sb, PLAN, "sql", [VARIANT], after_main=lambda: seq.append("normal-use"))
    assert out["works"] is True and seq == ["normal-use"] and len(sb.fired) == 1


def test_full_response_is_kept_for_feedback_even_when_storage_is_trimmed():
    big = "<head>" + "x" * 2500 + "</head><body>MARKER</body>"
    sb = FakeSandbox(ok(big, 401), ok(big, 401))
    out = refire(sb, {**PLAN, "marker": "MARKER"}, "sql", [VARIANT])
    assert "MARKER" in out["raw"][0]["body"]  # the summary sees the whole page
    assert len(out["responses"][0]["body"]) <= 2000
