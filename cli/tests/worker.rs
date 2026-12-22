use proofpatch_cli::worker::{
    CliError, DEFAULT_WORKER, Worker, detail_message, replay_url, resolve_worker,
};
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn submit_posts_source_and_mode_and_returns_run_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .and(body_json(
            json!({"source": "https://github.com/o/r", "mode": "full"}),
        ))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "run_id": "20261222-181500-a1b2",
            "mode": "full",
            "events": "/runs/20261222-181500-a1b2/events"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    let sub = w
        .submit(Some("https://github.com/o/r"), None, "full")
        .await
        .unwrap();
    assert_eq!(sub.run_id, "20261222-181500-a1b2");
    assert_eq!(sub.mode, "full");
}

#[tokio::test]
async fn submit_rate_limited_surfaces_detail_string() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(
            ResponseTemplate::new(429)
                .set_body_json(json!({"detail": "limit is 5 runs an hour; try again later"})),
        )
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    let err = w
        .submit(Some("https://github.com/o/r"), None, "full")
        .await
        .unwrap_err();
    match err {
        CliError::Worker { status, message } => {
            assert_eq!(status, 429);
            assert_eq!(message, "limit is 5 runs an hour; try again later");
        }
        other => panic!("expected worker error, got {other:?}"),
    }
}

#[tokio::test]
async fn submit_busy_surfaces_object_detail_with_run_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/runs"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "detail": {"message": "a run is already in progress", "run_id": "20261222-180000-0001"}
        })))
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    let err = w
        .submit(Some("https://github.com/o/r"), None, "full")
        .await
        .unwrap_err();
    match err {
        CliError::Worker { status, message } => {
            assert_eq!(status, 409);
            assert!(
                message.contains("a run is already in progress"),
                "{message}"
            );
            assert!(message.contains("20261222-180000-0001"), "{message}");
        }
        other => panic!("expected worker error, got {other:?}"),
    }
}

#[tokio::test]
async fn get_run_returns_none_while_running_and_parses_when_finished() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/runs/20261222-181500-a1b2"))
        .respond_with(
            ResponseTemplate::new(425).set_body_json(json!({"detail": "run has not finished"})),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/20261222-181500-a1b2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run_id": "20261222-181500-a1b2",
            "summary": {"source": "https://github.com/o/r", "fixed": true},
            "result": {"exploit": {"proven": {"finding_id": "f1"}}},
            "report_markdown": "# Report"
        })))
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    assert!(w.get_run("20261222-181500-a1b2").await.unwrap().is_none());
    let resp = w.get_run("20261222-181500-a1b2").await.unwrap().unwrap();
    assert_eq!(resp.run_id, "20261222-181500-a1b2");
    assert_eq!(resp.summary["fixed"], json!(true));
    assert_eq!(resp.result["exploit"]["proven"]["finding_id"], json!("f1"));
    assert_eq!(resp.report_markdown.as_deref(), Some("# Report"));
}

#[tokio::test]
async fn get_run_unknown_is_worker_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/runs/nope"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"detail": "no such run"})))
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    match w.get_run("nope").await.unwrap_err() {
        CliError::Worker { status, message } => {
            assert_eq!(status, 404);
            assert_eq!(message, "no such run");
        }
        other => panic!("expected worker error, got {other:?}"),
    }
}

#[tokio::test]
async fn receipt_returns_raw_bytes_or_worker_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/runs/ok/receipt"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0x50, 0x4b, 0x03, 0x04]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/plain/receipt"))
        .respond_with(
            ResponseTemplate::new(409)
                .set_body_json(json!({"detail": "this run has no receipt: not proven by marker"})),
        )
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    assert_eq!(w.receipt("ok").await.unwrap(), vec![0x50, 0x4b, 0x03, 0x04]);
    match w.receipt("plain").await.unwrap_err() {
        CliError::Worker { status, message } => {
            assert_eq!(status, 409);
            assert!(message.contains("no receipt"), "{message}");
        }
        other => panic!("expected worker error, got {other:?}"),
    }
}

#[tokio::test]
async fn public_key_and_health() {
    let server = MockServer::start().await;
    let pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n";
    Mock::given(method("GET"))
        .and(path("/receipts/key"))
        .respond_with(ResponseTemplate::new(200).set_body_string(pem))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"ok": true, "receipts": true})),
        )
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    assert_eq!(w.public_key_pem().await.unwrap(), pem);
    assert_eq!(w.health().await.unwrap()["receipts"], json!(true));
}

#[test]
fn detail_message_handles_strings_objects_and_junk() {
    assert_eq!(detail_message(r#"{"detail":"nope"}"#, 400), "nope");
    assert_eq!(
        detail_message(r#"{"detail":{"message":"busy","run_id":"r1"}}"#, 409),
        "busy (run r1)"
    );
    assert_eq!(
        detail_message(r#"{"detail":{"message":"busy"}}"#, 409),
        "busy"
    );
    assert_eq!(detail_message("not json", 502), "HTTP 502");
    assert_eq!(detail_message("", 500), "HTTP 500");
}

#[test]
fn worker_url_resolution_and_replay_link() {
    assert_eq!(resolve_worker(Some("http://x/")), "http://x");
    assert_eq!(resolve_worker(Some("http://x")), "http://x");
    let env_value = std::env::var("PROOFPATCH_WORKER").unwrap_or_default();
    let from_env = if env_value.trim().is_empty() {
        DEFAULT_WORKER
    } else {
        env_value.trim()
    };
    assert_eq!(resolve_worker(None), from_env.trim_end_matches('/'));
    assert_eq!(
        replay_url("https://site", "20261222-181500-a1b2"),
        "https://site/?run=20261222-181500-a1b2"
    );
}

#[test]
fn events_url_points_at_the_run_stream() {
    let w = Worker::new("https://worker.example/");
    assert_eq!(w.base(), "https://worker.example");
    assert_eq!(w.events_url("r1"), "https://worker.example/runs/r1/events");
}
