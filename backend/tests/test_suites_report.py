"""Report rendering of suite (dependency CVE) findings: facts, markdown section, agent prompt."""
import copy

from proofpatch.report import agent_prompt, build_facts, build_report, to_markdown
from test_exploit import scripted_nexus
from test_report import RESULT


def _dep(name="lodash", version="4.17.20", adv="GHSA-xxxx", fixed="4.17.21", imported=True):
    return {"id": f"dep_cve:package-advisory:{name}@{version}:{adv}", "type": "package-advisory",
            "family": "dep_cve",
            "subject": {"package": name, "version": version, "ecosystem": "npm", "advisories": [adv],
                        "fixed": [fixed] if fixed else [], "lockfile": "package-lock.json"},
            "title": f"Vulnerable dependency: {name}@{version}", "detail": "Prototype pollution",
            "evidence_state": "confirmed",
            "oracle": {"kind": "advisory-match", "result": f"{adv} lists npm:{name}@{version} as affected"},
            "remediation": f"Upgrade {name} to {fixed} or later (recommended; not applied)",
            "severity": "high",
            "reachability": {"imported": imported, "import_sites": ["src/a.js:3"] if imported else []}}


def _result(findings):
    r = copy.deepcopy(RESULT)
    r["suite_findings"] = findings
    return r


def test_facts_carry_suite_findings():
    facts = build_facts(_result([_dep()]))
    sf = facts["suite_findings"][0]
    assert sf["family"] == "dep_cve" and sf["evidence_state"] == "confirmed"
    assert set(sf) >= {"id", "type", "family", "title", "subject", "severity", "evidence_state", "oracle",
                       "detail", "remediation", "reachability"}


def test_markdown_lists_dependency_with_confirmation_sentence(tmp_path):
    rep = build_report(_result([_dep()]), scripted_nexus(tmp_path, ["not json"]))
    md = to_markdown(rep)
    assert "## Vulnerable dependencies" in md
    assert ("- **lodash@4.17.20** (npm) — GHSA-xxxx; severity high; fixed in 4.17.21; "
            "reachability: imported at src/a.js:3") in md
    assert "Confirmed by advisory match against OSV, not exploited." in md
    assert "Remediation:" in md and "Upgrade lodash to 4.17.21" in md


def test_markdown_not_imported_and_no_fix():
    r = _result([_dep(imported=False, fixed="")])
    r["exploit"] = {}
    md = to_markdown({"facts": build_facts(r), "prose": None})
    assert "reachability: not imported in scanned source" in md
    assert "fixed in none published" in md


def test_no_suite_findings_leaves_report_unchanged(tmp_path):
    plain = copy.deepcopy(RESULT)
    base = to_markdown(build_report(plain, scripted_nexus(tmp_path, ["not json"])))
    empty = to_markdown(build_report(_result([]), scripted_nexus(tmp_path, ["not json"])))
    assert base == empty and "Vulnerable dependencies" not in base


def test_agent_prompt_lists_dependency_updates(tmp_path):
    facts = build_facts(_result([_dep()]))
    p = agent_prompt(facts)
    assert "Dependency updates" in p and "lodash 4.17.20" in p and "GHSA-xxxx" in p and "4.17.21" in p
    assert "recommended" in p


def test_dep_only_run_keeps_template_prose_and_prompt(tmp_path):
    r = _result([_dep()])
    r["exploit"] = {}
    r["findings"] = []
    r["triaged"] = 0
    rep = build_report(r, scripted_nexus(tmp_path, []))  # any model call would fail
    assert "## Vulnerable dependencies" in rep["markdown"]
    assert "Dependency updates" in (rep["agent_prompt"] or "")


# --- Task 10: CLI render and worker summary -----------------------------------

def _cli_result(findings):
    from proofpatch import cli
    r = copy.deepcopy(RESULT)
    r["suite_findings"] = findings
    r.pop("exploit", None)
    r.pop("report", None)
    r.pop("benchmark", None)
    r["findings"] = []
    r["triaged"] = 0
    r["truncated"] = False
    return r, cli


def test_render_lists_confirmed_dependencies():
    r, cli = _cli_result([_dep(), _dep(name="minimist", version="1.2.5", adv="GHSA-yyyy", fixed="1.2.6")])
    out = cli.render(r)
    assert "Vulnerable dependencies: 2 confirmed (advisory match)" in out
    assert "  lodash@4.17.20 GHSA-xxxx fixed-in 4.17.21 imported at src/a.js:3" in out
    assert "  minimist@1.2.5 GHSA-yyyy fixed-in 1.2.6" in out
    assert "Run saved to" in out


def test_render_dependency_not_imported_and_no_fix():
    r, cli = _cli_result([_dep(imported=False, fixed="")])
    out = cli.render(r)
    assert "Vulnerable dependencies: 1 confirmed (advisory match)" in out
    assert "  lodash@4.17.20 GHSA-xxxx fixed-in none published not imported in scanned source" in out


def test_render_without_dependencies_has_no_dependency_line():
    r, cli = _cli_result([])
    assert "Vulnerable dependencies" not in cli.render(r)


def test_summarize_counts_suite_findings_by_family():
    from proofpatch import server
    r, _ = _cli_result([_dep(), _dep(name="minimist", version="1.2.5", adv="GHSA-yyyy", fixed="1.2.6")])
    s = server.summarize(r)
    assert s["suite_findings"] == {"total": 2, "by_family": {"dep_cve": 2}}
    assert [c["subject"]["package"] for c in s["suite_findings_cards"]] == ["lodash", "minimist"]
    assert s["suite_findings_cards"][0]["id"] == _dep()["id"]
    assert s["suite_findings_cards"][0]["oracle_kind"] == "advisory-match"


def test_summarize_old_result_without_suite_findings_is_empty():
    from proofpatch import server
    r = copy.deepcopy(RESULT)
    r.pop("suite_findings", None)
    r["findings"] = []
    s = server.summarize(r)
    assert s["suite_findings"] == {"total": 0, "by_family": {}}
    assert s["suite_findings_cards"] == []
