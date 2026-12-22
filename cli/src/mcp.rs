//! `proofpatch mcp`: a stdio MCP server exposing the worker as tools for coding agents.
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::transport::stdio;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt, schemars, tool, tool_handler, tool_router,
};
use serde_json::{Value, json};

use crate::prove::{WaitOutcome, wait_for_verdict};
use crate::verdict::build;
use crate::verify::verify_bundle;
use crate::worker::{Worker, replay_url};

#[derive(Clone)]
pub struct ProofpatchServer {
    worker: Worker,
    site: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ProveParams {
    /// Public GitHub URL of the repo to prove (send this or `code`, not both)
    pub source: Option<String>,
    /// Code snippet to review in reason mode, never executed (send this or `source`, not both)
    pub code: Option<String>,
    /// "full" (exploit in the sandbox) or "reason" (map, triage, proposed proof); default full
    pub mode: Option<String>,
    /// Seconds to wait for the run before answering {"status":"running"} (default 120, max 1800)
    pub wait_s: Option<u64>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetRunParams {
    /// The run id returned by `prove`
    pub run_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct VerifyParams {
    /// Local path to the receipt .zip
    pub path: String,
    /// Public key PEM to check against (default: the key the worker publishes)
    pub key: Option<String>,
}

fn json_result(v: &Value) -> CallToolResult {
    let text = serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into());
    let mut r = CallToolResult::success(vec![ContentBlock::text(text)]);
    r.structured_content = Some(v.clone());
    r
}

fn tool_error(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(msg.into())])
}

#[tool_router]
impl ProofpatchServer {
    #[tool(
        description = "Submit a public GitHub repo (or a code snippet) to the proofpatch worker, which maps routes, triages findings, exploits the top one in a sandbox, writes a patch and re-fires the exploit. Waits up to wait_s seconds and returns the verdict (status proven_and_fixed, proven_not_fixed, not_proven, reason_only, unsupported or error, plus the finding, CWE, patch diff and replay_url). If the run is still going it returns {\"status\":\"running\",\"run_id\"}: call get_run with that run_id to collect the verdict.",
        annotations(title = "Prove a repo", read_only_hint = false)
    )]
    async fn prove(
        &self,
        Parameters(p): Parameters<ProveParams>,
    ) -> Result<CallToolResult, McpError> {
        let source = p.source.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let code = p.code.as_deref().filter(|s| !s.trim().is_empty());
        let (source, code, mode) = match (source, code) {
            (Some(_), Some(_)) => return Ok(tool_error("pass either source or code, not both")),
            (None, None) => {
                return Ok(tool_error(
                    "pass a source (public GitHub URL) or code (snippet)",
                ));
            }
            (Some(s), None) => (Some(s), None, p.mode.as_deref().unwrap_or("full")),
            (None, Some(c)) => (None, Some(c), "reason"),
        };
        let submitted = match self.worker.submit(source, code, mode).await {
            Ok(s) => s,
            Err(e) => return Ok(tool_error(e.to_string())),
        };
        let wait_s = p.wait_s.unwrap_or(120).clamp(1, 1800);
        match wait_for_verdict(&self.worker, &self.site, &submitted.run_id, wait_s).await {
            Ok(WaitOutcome::Finished(v)) => Ok(json_result(
                &serde_json::to_value(&v).unwrap_or(Value::Null),
            )),
            Ok(WaitOutcome::Running) => Ok(json_result(&json!({
                "status": "running",
                "run_id": submitted.run_id,
                "replay_url": replay_url(&self.site, &submitted.run_id),
            }))),
            Err(e) => Ok(tool_error(e.to_string())),
        }
    }

    #[tool(
        description = "Get the verdict of a run started by `prove`, or {\"status\":\"running\",\"run_id\",\"replay_url\"} while it is still going.",
        annotations(title = "Get run", read_only_hint = true)
    )]
    async fn get_run(
        &self,
        Parameters(p): Parameters<GetRunParams>,
    ) -> Result<CallToolResult, McpError> {
        let run_id = p.run_id.trim();
        if run_id.is_empty() {
            return Ok(tool_error("run_id is empty"));
        }
        match self.worker.get_run(run_id).await {
            Ok(Some(resp)) => {
                let v = build(run_id, &self.site, &resp);
                Ok(json_result(
                    &serde_json::to_value(&v).unwrap_or(Value::Null),
                ))
            }
            Ok(None) => Ok(json_result(&json!({
                "status": "running",
                "run_id": run_id,
                "replay_url": replay_url(&self.site, run_id),
            }))),
            Err(e) => Ok(tool_error(e.to_string())),
        }
    }

    #[tool(
        description = "Verify a proofpatch receipt .zip offline: checks the Ed25519 signature and every file's SHA-256 against the key (a local PEM, or the key the worker publishes). Returns {\"valid\": true, ...} with the receipt, or an error saying what failed.",
        annotations(title = "Verify receipt", read_only_hint = true)
    )]
    async fn verify_receipt(
        &self,
        Parameters(p): Parameters<VerifyParams>,
    ) -> Result<CallToolResult, McpError> {
        let bundle = match std::fs::read(&p.path) {
            Ok(b) => b,
            Err(e) => return Ok(tool_error(format!("cannot read {}: {e}", p.path))),
        };
        let keys = match &p.key {
            Some(k) => match std::fs::read_to_string(k) {
                Ok(s) => vec![s],
                Err(e) => return Ok(tool_error(format!("cannot read key {k}: {e}"))),
            },
            None => match self.worker.public_key_pem().await {
                Ok(s) => vec![s],
                Err(e) => return Ok(tool_error(e.to_string())),
            },
        };
        match verify_bundle(&bundle, &keys) {
            Ok(v) => Ok(json_result(
                &json!({"valid": true, "key_id": v.key_id, "receipt": v.receipt}),
            )),
            Err(e) => Ok(tool_error(e.to_string())),
        }
    }

    #[tool(
        description = "The proofpatch worker's health: whether the sandbox is available, receipts, the active run, and the rate limits.",
        annotations(title = "Worker health", read_only_hint = true)
    )]
    async fn health(&self) -> Result<CallToolResult, McpError> {
        match self.worker.health().await {
            Ok(v) => Ok(json_result(&v)),
            Err(e) => Ok(tool_error(e.to_string())),
        }
    }
}

#[tool_handler(
    name = "proofpatch",
    version = "0.1.0",
    instructions = "Prove a vulnerability in a repo before opening a pull request: `prove` runs the proofpatch pipeline on the public worker and returns a verdict; `get_run` collects a long run; `verify_receipt` checks a signed receipt offline; `health` shows worker status and limits. Only report a finding as proven when the verdict status is proven_and_fixed or proven_not_fixed."
)]
impl ServerHandler for ProofpatchServer {}

/// Run the stdio MCP server until the client closes it.
pub async fn serve(worker: Worker, site: String) -> anyhow::Result<()> {
    let server = ProofpatchServer { worker, site };
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
