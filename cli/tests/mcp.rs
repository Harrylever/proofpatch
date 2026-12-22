use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Mcp {
    fn start(worker: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_proofpatch"))
            .args(["mcp", "--worker", worker])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn proofpatch mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, v: Value) {
        writeln!(self.stdin, "{v}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "mcp server closed stdout before answering {method}");
            let v: Value = match serde_json::from_str(line.trim()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }

    fn init(&mut self) -> Value {
        let r = self.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "cli-test", "version": "0.1"}}),
        );
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        r
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}));
        r.get("result")
            .cloned()
            .unwrap_or_else(|| panic!("no result for {name}: {r}"))
    }

    fn close(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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
        "result": {"exploit": {"patch": {"fixed": true, "attempts": [{"n": 1, "diff": "--- a\n+++ b\n"}]}}},
        "report_markdown": "# Report"
    })
}

fn text_of(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[test]
fn initialize_and_tools_list_expose_the_four_tools() {
    let mut m = Mcp::start("http://127.0.0.1:1");
    let init = m.init();
    assert_eq!(init["result"]["serverInfo"]["name"], "proofpatch");
    let list = m.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, vec!["get_run", "health", "prove", "verify_receipt"]);
    let health = tools.iter().find(|t| t["name"] == "health").unwrap();
    assert_eq!(health["annotations"]["readOnlyHint"], json!(true));
    let prove = tools.iter().find(|t| t["name"] == "prove").unwrap();
    assert_ne!(prove["annotations"]["readOnlyHint"], json!(true));
    m.close();
}

#[test]
fn health_tool_returns_worker_health() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"ok": true, "sandbox": true, "receipts": true})),
            )
            .mount(&server)
            .await;
        server
    });
    let mut m = Mcp::start(&server.uri());
    m.init();
    let r = m.call("health", json!({}));
    assert_ne!(r["isError"], json!(true), "{r}");
    assert!(text_of(&r).contains("sandbox"), "{r}");
    m.close();
}

#[test]
fn prove_rejects_bad_arguments_as_tool_errors() {
    let mut m = Mcp::start("http://127.0.0.1:1");
    m.init();
    let both = m.call(
        "prove",
        json!({"source": "https://github.com/o/r", "code": "x"}),
    );
    assert_eq!(both["isError"], json!(true));
    assert!(
        text_of(&both).contains("source") && text_of(&both).contains("code"),
        "{both}"
    );
    let neither = m.call("prove", json!({}));
    assert_eq!(neither["isError"], json!(true));
    m.close();
}

#[test]
fn prove_returns_verdict_when_the_run_finishes_in_time() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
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
            .respond_with(ResponseTemplate::new(200).set_body_json(finished_body()))
            .mount(&server)
            .await;
        server
    });
    let mut m = Mcp::start(&server.uri());
    m.init();
    let r = m.call(
        "prove",
        json!({"source": "https://github.com/o/r", "wait_s": 10}),
    );
    assert_ne!(r["isError"], json!(true), "{r}");
    let v: Value = serde_json::from_str(&text_of(&r)).expect("verdict json in text");
    assert_eq!(v["status"], "proven_and_fixed");
    assert_eq!(v["run_id"], "r1");
    assert_eq!(r["structuredContent"]["status"], "proven_and_fixed");
    m.close();
}

#[test]
fn prove_returns_running_then_get_run_finishes_it() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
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
        Mock::given(method("GET"))
            .and(path("/runs/r1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(finished_body()))
            .mount(&server)
            .await;
        server
    });
    let mut m = Mcp::start(&server.uri());
    m.init();
    let r = m.call(
        "prove",
        json!({"source": "https://github.com/o/r", "wait_s": 1}),
    );
    assert_ne!(r["isError"], json!(true), "{r}");
    let v: Value = serde_json::from_str(&text_of(&r)).unwrap();
    assert_eq!(v["status"], "running");
    assert_eq!(v["run_id"], "r1");
    assert!(v["replay_url"].as_str().unwrap().ends_with("/?run=r1"));

    let done = m.call("get_run", json!({"run_id": "r1"}));
    assert_ne!(done["isError"], json!(true), "{done}");
    let v: Value = serde_json::from_str(&text_of(&done)).unwrap();
    assert_eq!(v["status"], "proven_and_fixed");
    m.close();
}

#[test]
fn verify_receipt_tool_accepts_fixture_and_rejects_tampered() {
    let mut m = Mcp::start("http://127.0.0.1:1");
    m.init();
    let bundle = format!("{FIXTURES}/py_receipt.zip");
    let key = format!("{FIXTURES}/py_receipt_key.pem");
    let ok = m.call("verify_receipt", json!({"path": bundle, "key": key}));
    assert_ne!(ok["isError"], json!(true), "{ok}");
    let v: Value = serde_json::from_str(&text_of(&ok)).unwrap();
    assert_eq!(v["valid"], json!(true));
    assert_eq!(v["receipt"]["finding"]["route"], json!("POST /login"));

    let bad_path = std::env::temp_dir().join(format!("pp-mcp-bad-{}.zip", std::process::id()));
    std::fs::write(&bad_path, b"not a zip").unwrap();
    let bad = m.call(
        "verify_receipt",
        json!({"path": bad_path.to_string_lossy(), "key": key}),
    );
    assert_eq!(bad["isError"], json!(true));
    let _ = std::fs::remove_file(bad_path);
    m.close();
}

#[test]
fn worker_error_is_a_tool_error_and_the_session_stays_alive() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/runs"))
            .respond_with(
                ResponseTemplate::new(429)
                    .set_body_json(json!({"detail": "limit is 5 runs an hour; try again later"})),
            )
            .mount(&server)
            .await;
        server
    });
    let mut m = Mcp::start(&server.uri());
    m.init();
    let r = m.call("prove", json!({"source": "https://github.com/o/r"}));
    assert_eq!(r["isError"], json!(true));
    assert!(text_of(&r).contains("limit is 5 runs an hour"), "{r}");
    let list = m.request("tools/list", json!({}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
    m.close();
}
