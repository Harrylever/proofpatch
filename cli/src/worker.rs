//! HTTP client for the proofpatch worker (`backend/proofpatch/server.py`).
//! The CLI is a thin client: the worker owns the engine, the sandbox and the public-mode limits.
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_WORKER: &str = "https://worker-0619237deb5d8e22.up.railway.app";
pub const DEFAULT_SITE: &str = "https://proofpatch.up.railway.app";

#[derive(Debug)]
pub enum CliError {
    /// The worker answered with a non-2xx status and a human message.
    Worker { status: u16, message: String },
    /// The worker could not be reached or answered something unreadable.
    Network(String),
    /// Bad command-line arguments.
    Usage(String),
    /// A receipt bundle failed its check.
    Receipt(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Worker { status, message } => write!(f, "worker error {status}: {message}"),
            CliError::Network(m) => write!(f, "{m}"),
            CliError::Usage(m) => write!(f, "{m}"),
            CliError::Receipt(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CliError {}

/// The worker URL: `--worker` flag, then `PROOFPATCH_WORKER`, then the public worker.
pub fn resolve_worker(flag: Option<&str>) -> String {
    let raw = flag
        .map(str::to_string)
        .or_else(|| {
            std::env::var("PROOFPATCH_WORKER")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_WORKER.to_string());
    raw.trim().trim_end_matches('/').to_string()
}

/// The site URL used for replay links: `PROOFPATCH_SITE`, then the live site.
pub fn resolve_site() -> String {
    let raw = std::env::var("PROOFPATCH_SITE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SITE.to_string());
    raw.trim().trim_end_matches('/').to_string()
}

pub fn replay_url(site: &str, run_id: &str) -> String {
    format!("{}/?run={}", site.trim_end_matches('/'), run_id)
}

/// One line from a worker error body: FastAPI's `detail` as a string, or `{message, run_id}`.
pub fn detail_message(body: &str, status: u16) -> String {
    let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match parsed.get("detail") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Object(o)) => {
            let message = o.get("message").and_then(Value::as_str).unwrap_or("");
            let run = o
                .get("run_id")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty());
            match (message.is_empty(), run) {
                (false, Some(run_id)) => format!("{message} (run {run_id})"),
                (false, None) => message.to_string(),
                (true, Some(run_id)) => format!("run {run_id}"),
                (true, None) => format!("HTTP {status}"),
            }
        }
        _ => format!("HTTP {status}"),
    }
}

#[derive(Serialize)]
struct RunRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    mode: &'a str,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Submitted {
    pub run_id: String,
    pub mode: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunResponse {
    pub run_id: String,
    pub summary: Value,
    pub result: Value,
    #[serde(default)]
    pub report_markdown: Option<String>,
}

#[derive(Clone)]
pub struct Worker {
    base: String,
    client: reqwest::Client,
    stream_client: reqwest::Client,
}

impl Worker {
    pub fn new(base: impl Into<String>) -> Self {
        let base = base.into().trim().trim_end_matches('/').to_string();
        // reqwest is built without a bundled rustls provider; install ring as the process default.
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            // rustls deprecates ring's provider for lacking post-quantum key exchange; ring is
            // kept because aws-lc-sys cannot be cross-compiled to macOS from Linux.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("building the http client cannot fail with fixed options");
        // No total timeout: a run can stream for many minutes; callers enforce their own deadline.
        let stream_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .build()
            .expect("building the http client cannot fail with fixed options");
        Self {
            base,
            client,
            stream_client,
        }
    }

    /// The client for long-lived SSE streams (no total timeout).
    pub fn stream_client(&self) -> &reqwest::Client {
        &self.stream_client
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn events_url(&self, run_id: &str) -> String {
        format!("{}/runs/{}/events", self.base, run_id)
    }

    fn network(&self, err: reqwest::Error) -> CliError {
        CliError::Network(format!(
            "could not reach the worker at {}: {err}",
            self.base
        ))
    }

    async fn check(&self, resp: reqwest::Response) -> Result<reqwest::Response, CliError> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        Err(CliError::Worker {
            status,
            message: detail_message(&body, status),
        })
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response, CliError> {
        let resp = req.send().await.map_err(|e| self.network(e))?;
        self.check(resp).await
    }

    pub async fn submit(
        &self,
        source: Option<&str>,
        code: Option<&str>,
        mode: &str,
    ) -> Result<Submitted, CliError> {
        let body = RunRequest { source, code, mode };
        let resp = self
            .send(self.client.post(format!("{}/runs", self.base)).json(&body))
            .await?;
        resp.json::<Submitted>()
            .await
            .map_err(|e| CliError::Network(format!("unreadable worker answer: {e}")))
    }

    /// The finished run, or `None` while the worker answers 425 (still running).
    pub async fn get_run(&self, run_id: &str) -> Result<Option<RunResponse>, CliError> {
        let resp = self
            .client
            .get(format!("{}/runs/{}", self.base, run_id))
            .send()
            .await
            .map_err(|e| self.network(e))?;
        if resp.status().as_u16() == 425 {
            return Ok(None);
        }
        let resp = self.check(resp).await?;
        resp.json::<RunResponse>()
            .await
            .map(Some)
            .map_err(|e| CliError::Network(format!("unreadable worker answer: {e}")))
    }

    pub async fn receipt(&self, run_id: &str) -> Result<Vec<u8>, CliError> {
        let resp = self
            .send(
                self.client
                    .get(format!("{}/runs/{}/receipt", self.base, run_id)),
            )
            .await?;
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| CliError::Network(format!("could not read the receipt: {e}")))
    }

    pub async fn public_key_pem(&self) -> Result<String, CliError> {
        let resp = self
            .send(self.client.get(format!("{}/receipts/key", self.base)))
            .await?;
        resp.text()
            .await
            .map_err(|e| CliError::Network(format!("could not read the public key: {e}")))
    }

    pub async fn health(&self) -> Result<Value, CliError> {
        let resp = self
            .send(self.client.get(format!("{}/health", self.base)))
            .await?;
        resp.json::<Value>()
            .await
            .map_err(|e| CliError::Network(format!("unreadable worker answer: {e}")))
    }
}
