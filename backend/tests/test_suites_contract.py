import pytest
from proofpatch import evidence


def test_confirmed_branch_is_legal_and_terminal_for_suites():
    assert "confirmed" in evidence.STATES
    assert evidence.advance("attempted", "oracle_confirmed") == "confirmed"
    assert evidence.advance("confirmed", "patch_attempt") == "fix_attempted"
    with pytest.raises(ValueError):
        evidence.advance("candidate", "oracle_confirmed")


def test_suite_finding_state_tracks_confirmation_and_patch():
    f = {"evidence_state": "confirmed"}
    assert evidence.suite_finding_state(f) == "confirmed"
    assert evidence.suite_finding_state({"evidence_state": "candidate"}) == "candidate"
    assert evidence.suite_finding_state(f, {"fixed": True}) == "exploit_blocked"
    assert evidence.suite_finding_state(f, {"fixed": True, "root_cause_verified": True}) == "exploit_blocked"
    assert evidence.suite_finding_state(f, {"fixed": True, "regression": {"normal_use_passed": True}}) == "regression_passed"
    assert evidence.suite_finding_state(
        f, {"fixed": True, "regression": {"normal_use_passed": True}, "root_cause_verified": True}
    ) == "fix_verified"
    assert evidence.suite_finding_state(f, {"fixed": False}) == "inconclusive"
