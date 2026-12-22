use proofpatch_cli::verdict::{Chain, Status, build, exit_code, render_text};
use proofpatch_cli::worker::RunResponse;
use serde_json::{Value, json};

fn card() -> Value {
    json!({
        "id": "p1",
        "route": "POST /login",
        "kind": "sql",
        "where": "src/server.js:42",
        "call": "db.query(sql)",
        "via": "req.body.username",
        "score": 9,
        "exploitable": true,
        "parsed": true,
        "vuln_type": "sql_injection",
        "reason": "request input reaches query",
        "tags": {"title": "SQL injection", "cwe": {"id": "CWE-89", "name": "SQL Injection", "url": "https://cwe.mitre.org/data/definitions/89.html"}, "asvs": []},
        "label": "SQL injection"
    })
}

fn summary(mut overrides: Value) -> Value {
    let mut mut_base = json!({
        "source": "https://github.com/o/r",
        "commit": "abc123",
        "mode": "full",
        "files": 5,
        "findings": 3,
        "leads": 1,
        "proven": null,
        "proof": null,
        "fixed": false,
        "outcome": null,
        "root_cause_verified": false,
        "verification": null,
        "summary": "A summary of the run.",
        "error": null,
        "benchmark": null,
        "unsupported": null,
        "stack": {"language": "javascript", "framework": "express"},
        "suite_findings": {"total": 0, "by_family": {}},
        "suite_findings_cards": [],
        "chain": null
    });
    for (k, v) in overrides.as_object_mut().unwrap() {
        mut_base[k] = v.take();
    }
    mut_base
}

fn resp(summary: Value, result: Value) -> RunResponse {
    RunResponse {
        run_id: "20261222-181500-a1b2".into(),
        summary,
        result,
        report_markdown: Some("# Report".into()),
    }
}

const SITE: &str = "https://proofpatch.up.railway.app";

#[test]
fn marker_proof_fixed_is_proven_and_fixed_with_diff() {
    let result = json!({
        "exploit": {"patch": {"fixed": true, "attempts": [
            {"n": 1, "diff": "--- a/src/server.js\n+++ b/src/server.js\n", "fixed": true}
        ]}}
    });
    let v = build(
        "20261222-181500-a1b2",
        SITE,
        &resp(
            summary(
                json!({"proven": card(), "proof": "marker", "fixed": true, "outcome": "fixed"}),
            ),
            result,
        ),
    );
    assert_eq!(v.status, Status::ProvenAndFixed);
    let p = v.proven.as_ref().expect("proven card");
    assert_eq!(p.title, "SQL injection");
    assert_eq!(p.route, "POST /login");
    assert_eq!(p.where_, "src/server.js:42");
    assert_eq!(p.cwe.as_deref(), Some("CWE-89"));
    assert_eq!(p.proof.as_deref(), Some("marker"));
    assert!(
        v.patch_diff
            .as_deref()
            .unwrap()
            .contains("+++ b/src/server.js")
    );
    assert_eq!(exit_code(&v), 0);
    let text = render_text(&v);
    assert!(text.contains("PROVEN AND FIXED"), "{text}");
    assert!(text.contains("SQL injection"), "{text}");
    assert!(text.contains("POST /login"), "{text}");
    assert!(text.contains("(CWE-89)"), "{text}");
    assert!(text.contains("proven by marker"), "{text}");
    assert!(
        text.contains("replay: https://proofpatch.up.railway.app/?run=20261222-181500-a1b2"),
        "{text}"
    );
}

#[test]
fn proven_chain_fixed_is_proven_and_fixed_with_chain_diff() {
    let result = json!({
        "exploit": {"chain": {"title": "Open redirect → SSRF", "confirmed": true,
            "patch": {"fixed": true, "diff": "--- a/src/redirect.js\n+++ b/src/redirect.js\n"}}}
    });
    let v = build(
        "20261222-181500-a1b2",
        SITE,
        &resp(
            summary(
                json!({"proven": null, "fixed": true, "chain": {"title": "Open redirect → SSRF", "proven": true, "fixed": true, "outcome": "fixed"}}),
            ),
            result,
        ),
    );
    assert_eq!(v.status, Status::ProvenAndFixed);
    assert_eq!(
        v.chain,
        Some(Chain {
            title: "Open redirect → SSRF".into(),
            proven: true,
            fixed: true
        })
    );
    assert!(v.patch_diff.as_deref().unwrap().contains("src/redirect.js"));
    assert_eq!(exit_code(&v), 0);
    let text = render_text(&v);
    assert!(text.contains("PROVEN AND FIXED"), "{text}");
    assert!(text.contains("Open redirect → SSRF"), "{text}");
    assert!(text.contains("attack chain"), "{text}");
}

#[test]
fn proven_not_fixed_exits_one() {
    let result = json!({"exploit": {"patch": {"fixed": false, "attempts": [{"n": 1, "diff": "", "fixed": false}]}}});
    let v = build(
        "r1",
        SITE,
        &resp(
            summary(json!({"proven": card(), "proof": "marker", "fixed": false})),
            result,
        ),
    );
    assert_eq!(v.status, Status::ProvenNotFixed);
    assert_eq!(v.patch_diff, None);
    assert_eq!(exit_code(&v), 1);
    assert!(render_text(&v).contains("NOT FIXED"));
}

#[test]
fn reason_mode_with_nothing_proven_is_reason_only() {
    let v = build(
        "r1",
        SITE,
        &resp(summary(json!({"mode": "reason"})), json!({})),
    );
    assert_eq!(v.status, Status::ReasonOnly);
    assert_eq!(exit_code(&v), 1);
}

#[test]
fn unsupported_wins_over_error() {
    let v = build(
        "r1",
        SITE,
        &resp(
            summary(json!({"unsupported": {"message": "not supported yet"}, "error": "boom"})),
            json!({}),
        ),
    );
    assert_eq!(v.status, Status::Unsupported);
    assert_eq!(exit_code(&v), 1);
}

#[test]
fn error_is_reported() {
    let v = build(
        "r1",
        SITE,
        &resp(summary(json!({"error": "boom"})), json!({})),
    );
    assert_eq!(v.status, Status::Error);
    assert_eq!(v.error.as_deref(), Some("boom"));
    assert_eq!(exit_code(&v), 1);
}

#[test]
fn full_run_with_no_proof_is_not_proven() {
    let v = build("r1", SITE, &resp(summary(json!({})), json!({})));
    assert_eq!(v.status, Status::NotProven);
    assert_eq!(exit_code(&v), 1);
    let text = render_text(&v);
    assert!(text.contains("NOT PROVEN"), "{text}");
    assert!(
        text.contains("replay: https://proofpatch.up.railway.app/?run=r1"),
        "{text}"
    );
}

#[test]
fn verdict_serializes_with_spec_field_names() {
    let v = build(
        "r1",
        SITE,
        &resp(
            summary(json!({"proven": card(), "proof": "marker", "fixed": true})),
            json!({}),
        ),
    );
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["status"], "proven_and_fixed");
    assert_eq!(j["proven"]["where"], "src/server.js:42");
    assert_eq!(j["replay_url"], "https://proofpatch.up.railway.app/?run=r1");
    assert!(j.get("error").is_some(), "error is null, not omitted: {j}");
    assert_eq!(j["findings"], 3);
    assert_eq!(j["leads"], 1);
}
