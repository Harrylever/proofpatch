use std::time::Duration;

use proofpatch_cli::prove::{ProveOptions, WaitOutcome, run, wait_for_verdict};
use proofpatch_cli::verdict::{Status, Verdict};
use proofpatch_cli::worker::Worker;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SITE: &str = "https://site.test";

fn sse(events: &[(&str, Value)]) -> String {
    let mut out = String::new();
    for (i, (name, data)) in events.iter().enumerate() {
        out.push_str(&format!(
            "id: {i}\nevent: {name}\ndata: {}\n\n",
            serde_json::to_string(data).unwrap()
        ));
    }
    out
}

fn finished_body() -> Value {
    json!({
        "run_id": "r1",
        "summary": {
            "source": "https://github.com/o/r", "mode": "full", "findings": 3, "leads": 1,
            "proven": {"id": "p1", "route": "POST /login", "where": "src/server.js:42", "vuln_type": "sql_injection",
                "tags": {"title": "SQL injection", "cwe": {"id": "CWE-89"}}},
            "proof": "marker", "fixed": true, "error": null, "unsupported": null, "chain": null,
            "summary": "SQL injection on POST /login was proven and fixed."
        },
        "result": {"exploit": {"patch": {"fixed": true, "attempts": [{"n": 1, "diff": "--- a/src/server.js\n+++ b/src/server.js\n"}]}}},
        "report_markdown": "# Report"
    })
}

fn opts(worker: &str) -> ProveOptions {
    ProveOptions {
        source: Some("https://github.com/o/r".into()),
        code: None,
        mode: "full".into(),
        timeout_s: 10,
        json: false,
        quiet: false,
        verbose: false,
        worker: worker.into(),
        site: SITE.into(),
    }
}

async fn mount_success(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/runs"))
        .and(body_json(
            json!({"source": "https://github.com/o/r", "mode": "full"}),
        ))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[
                    (
                        "run",
                        json!({"run_id": "r1", "source": "https://github.com/o/r", "mode": "full"}),
                    ),
                    ("step", json!({"step": "map", "status": "start"})),
                    ("step", json!({"step": "map", "status": "done"})),
                    ("done", json!({"run_id": "r1", "fixed": true})),
                ])),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(finished_body()))
        .mount(server)
        .await;
}

#[tokio::test]
async fn success_json_prints_verdict_and_exits_zero() {
    let server = MockServer::start().await;
    mount_success(&server).await;
    let mut o = opts(&server.uri());
    o.json = true;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(o, &mut out, &mut err).await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let v: Verdict = serde_json::from_slice(&out).expect("stdout is a verdict");
    assert_eq!(v.status, Status::ProvenAndFixed);
    assert_eq!(v.run_id, "r1");
    assert_eq!(v.replay_url, "https://site.test/?run=r1");
    assert!(v.patch_diff.unwrap().contains("+++ b/src/server.js"));
    assert!(
        err.is_empty(),
        "json mode prints nothing else: {}",
        String::from_utf8_lossy(&err)
    );
}

#[tokio::test]
async fn success_text_streams_steps_to_stderr_and_verdict_to_stdout() {
    let server = MockServer::start().await;
    mount_success(&server).await;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(opts(&server.uri()), &mut out, &mut err).await;
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    let err = String::from_utf8(err).unwrap();
    assert!(out.contains("PROVEN AND FIXED"), "{out}");
    assert!(out.contains("replay: https://site.test/?run=r1"), "{out}");
    assert!(err.contains("map done"), "{err}");
}

#[tokio::test]
async fn early_stream_close_falls_back_to_polling() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("step", json!({"step": "map", "status": "start"}))])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(
            ResponseTemplate::new(425).set_body_json(json!({"detail": "run has not finished"})),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(finished_body()))
        .mount(&server)
        .await;

    let mut o = opts(&server.uri());
    o.json = true;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(o, &mut out, &mut err).await,
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let v: Verdict = serde_json::from_slice(&out).unwrap();
    assert_eq!(v.status, Status::ProvenAndFixed);
}

#[tokio::test]
async fn error_event_reports_error_and_exits_one() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[(
                    "error",
                    json!({"run_id": "r1", "message": "Boom: failed"}),
                )])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"detail": "no such run"})))
        .mount(&server)
        .await;

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(opts(&server.uri()), &mut out, &mut err).await;
    assert_eq!(code, 1);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("ERROR"), "{out}");
    assert!(out.contains("Boom: failed"), "{out}");
    assert!(out.contains("https://site.test/?run=r1"), "{out}");
}

#[tokio::test]
async fn worker_limit_on_submit_exits_two_with_message() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(429)
                .set_body_json(json!({"detail": "limit is 5 runs an hour; try again later"})),
        )
        .mount(&server)
        .await;

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(opts(&server.uri()), &mut out, &mut err).await;
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("limit is 5 runs an hour; try again later")
    );
}

#[tokio::test]
async fn code_snippet_is_sent_as_reason_mode() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .and(body_json(
            json!({"code": "exec(req.query.cmd)", "mode": "reason"}),
        ))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "reason"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("done", json!({"run_id": "r1"}))])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run_id": "r1",
            "summary": {"source": "pasted code", "mode": "reason", "findings": 1, "leads": 1, "proven": null, "fixed": false, "chain": null, "error": null, "unsupported": null},
            "result": {},
            "report_markdown": null
        })))
        .mount(&server)
        .await;

    let mut o = opts(&server.uri());
    o.source = None;
    o.code = Some("exec(req.query.cmd)".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(run(o, &mut out, &mut err).await, 1);
    assert!(String::from_utf8(out).unwrap().contains("NOT RUN"));
}

#[tokio::test]
async fn source_and_code_validation_exits_two_without_calling_the_worker() {
    let mut o = opts("http://127.0.0.1:1");
    o.source = None;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(o, &mut out, &mut err).await, 2);
    assert!(String::from_utf8(err).unwrap().contains("source"));

    let mut o = opts("http://127.0.0.1:1");
    o.code = Some("x".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(o, &mut out, &mut err).await, 2);
    assert!(String::from_utf8(err).unwrap().contains("code"));
}

#[tokio::test]
async fn timeout_exits_two_with_run_id_and_replay_link() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("done", json!({"run_id": "r1"}))])),
        )
        .mount(&server)
        .await;

    let mut o = opts(&server.uri());
    o.timeout_s = 1;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(o, &mut out, &mut err).await;
    assert_eq!(code, 2);
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("r1"), "{err}");
    assert!(err.contains("https://site.test/?run=r1"), "{err}");
}

#[tokio::test]
async fn wait_for_verdict_returns_running_when_wait_elapses() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("done", json!({"run_id": "r1"}))])),
        )
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    match wait_for_verdict(&w, SITE, "r1", 1).await.unwrap() {
        WaitOutcome::Running => {}
        WaitOutcome::Finished(v) => panic!("expected running, got {v:?}"),
    }
}

#[tokio::test]
async fn polling_fallback_carries_the_result_without_refetching() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("step", json!({"step": "map", "status": "start"}))])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(
            ResponseTemplate::new(425).set_body_json(json!({"detail": "run has not finished"})),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(finished_body()))
        .expect(1) // the result is carried out of the fallback, not fetched again afterwards
        .mount(&server)
        .await;

    let mut o = opts(&server.uri());
    o.json = true;
    o.timeout_s = 15;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(o, &mut out, &mut err).await,
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let v: Verdict = serde_json::from_slice(&out).unwrap();
    assert_eq!(v.status, Status::ProvenAndFixed);
}

#[tokio::test]
async fn polling_fallback_recovers_a_terminal_error_event() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("step", json!({"step": "map", "status": "start"}))])),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[(
                    "error",
                    json!({"run_id": "r1", "message": "Boom: failed"}),
                )])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(
            ResponseTemplate::new(425).set_body_json(json!({"detail": "run has not finished"})),
        )
        .mount(&server)
        .await;

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(opts(&server.uri()), &mut out, &mut err).await;
    assert_eq!(
        code,
        1,
        "expected the worker error, not a timeout: {}",
        String::from_utf8_lossy(&err)
    );
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("ERROR"), "{out}");
    assert!(out.contains("Boom: failed"), "{out}");
}

#[tokio::test]
async fn final_result_fetch_is_bounded_by_the_deadline() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(json!({"run_id": "r1", "mode": "full"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/events"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(&[("done", json!({"run_id": "r1"}))])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/r1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .set_body_json(finished_body()),
        )
        .mount(&server)
        .await;

    let mut o = opts(&server.uri());
    o.timeout_s = 1;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(o, &mut out, &mut err).await;
    assert_eq!(code, 2, "final fetch must respect the deadline");
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("r1"), "{err}");
    assert!(err.contains("https://site.test/?run=r1"), "{err}");
}

#[tokio::test]
async fn a_failing_output_writer_is_an_error_not_a_success() {
    struct Fail;
    impl std::io::Write for Fail {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe closed",
            ))
        }
    }
    let server = MockServer::start().await;
    mount_success(&server).await;
    let mut out = Fail;
    let mut err = Vec::new();
    assert_eq!(run(opts(&server.uri()), &mut out, &mut err).await, 2);
    assert!(!String::from_utf8(err).unwrap().is_empty());
}
