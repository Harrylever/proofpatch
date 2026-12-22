//! The result of a run as the CLI and MCP server report it: one struct, rendered as text or JSON.
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::worker::{RunResponse, replay_url};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    ProvenAndFixed,
    ProvenNotFixed,
    NotProven,
    ReasonOnly,
    Unsupported,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proven {
    pub title: String,
    pub route: String,
    #[serde(rename = "where")]
    pub where_: String,
    pub cwe: Option<String>,
    pub proof: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chain {
    pub title: String,
    pub proven: bool,
    pub fixed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub run_id: String,
    pub replay_url: String,
    pub source: String,
    pub mode: String,
    pub status: Status,
    pub proven: Option<Proven>,
    pub chain: Option<Chain>,
    pub fixed: bool,
    pub findings: usize,
    pub leads: usize,
    pub patch_diff: Option<String>,
    pub report_summary: Option<String>,
    pub error: Option<String>,
}

fn str_at<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn proven_from(summary: &Value) -> Option<Proven> {
    let card = summary.get("proven").filter(|p| p.is_object())?;
    let title = card
        .pointer("/tags/title")
        .and_then(Value::as_str)
        .or_else(|| str_at(card, "vuln_type"))
        .or_else(|| str_at(card, "label"))
        .unwrap_or("finding")
        .to_string();
    Some(Proven {
        title,
        route: str_at(card, "route").unwrap_or("").to_string(),
        where_: str_at(card, "where").unwrap_or("").to_string(),
        cwe: card
            .pointer("/tags/cwe/id")
            .and_then(Value::as_str)
            .map(str::to_string),
        proof: str_at(summary, "proof").map(str::to_string),
    })
}

fn chain_from(summary: &Value) -> Option<Chain> {
    let c = summary.get("chain").filter(|c| c.is_object())?;
    Some(Chain {
        title: str_at(c, "title").unwrap_or("attack chain").to_string(),
        proven: c.get("proven").and_then(Value::as_bool).unwrap_or(false),
        fixed: c.get("fixed").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn last_nonempty_diff(attempts: Option<&Value>) -> Option<String> {
    attempts?
        .as_array()?
        .iter()
        .rev()
        .filter_map(|a| str_at(a, "diff"))
        .next()
        .map(str::to_string)
}

fn fixed_diff(result: &Value, single_proven: bool) -> Option<String> {
    if single_proven {
        let patch = result.pointer("/exploit/patch")?;
        return last_nonempty_diff(patch.get("attempts"));
    }
    let patch = result.pointer("/exploit/chain/patch")?;
    str_at(patch, "diff")
        .map(str::to_string)
        .or_else(|| last_nonempty_diff(patch.get("attempts")))
}

pub fn build(run_id: &str, site: &str, resp: &RunResponse) -> Verdict {
    let summary = &resp.summary;
    let proven = proven_from(summary);
    let chain = chain_from(summary);
    let fixed = summary
        .get("fixed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let error = str_at(summary, "error").map(str::to_string);
    let mode = str_at(summary, "mode").unwrap_or("full").to_string();
    let chain_proven = chain.as_ref().is_some_and(|c| c.proven);
    let proven_any = proven.is_some() || chain_proven;
    let unsupported = summary
        .get("unsupported")
        .is_some_and(|u| !u.is_null() && u != &Value::Bool(false));

    let status = if unsupported {
        Status::Unsupported
    } else if error.is_some() {
        Status::Error
    } else if (proven.is_some() && fixed)
        || (chain_proven && chain.as_ref().is_some_and(|c| c.fixed))
    {
        Status::ProvenAndFixed
    } else if proven_any {
        Status::ProvenNotFixed
    } else if mode == "reason" {
        Status::ReasonOnly
    } else {
        Status::NotProven
    };

    let patch_diff = if status == Status::ProvenAndFixed {
        fixed_diff(&resp.result, proven.is_some())
    } else {
        None
    };

    Verdict {
        run_id: run_id.to_string(),
        replay_url: replay_url(site, run_id),
        source: str_at(summary, "source").unwrap_or("").to_string(),
        mode,
        status,
        proven,
        chain,
        fixed,
        findings: summary.get("findings").and_then(Value::as_u64).unwrap_or(0) as usize,
        leads: summary.get("leads").and_then(Value::as_u64).unwrap_or(0) as usize,
        patch_diff,
        report_summary: str_at(summary, "summary").map(str::to_string),
        error,
    }
}

/// 0 only when the run proved a flaw and the fix held; 1 for every other finished outcome.
pub fn exit_code(v: &Verdict) -> i32 {
    if v.status == Status::ProvenAndFixed {
        0
    } else {
        1
    }
}

pub fn render_text(v: &Verdict) -> String {
    let replay = format!("  replay: {}", v.replay_url);
    match v.status {
        Status::ProvenAndFixed => {
            let mut lines = Vec::new();
            if let Some(p) = &v.proven {
                let cwe = p
                    .cwe
                    .as_deref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                lines.push(format!(
                    "PROVEN AND FIXED — {} on {}{cwe}",
                    p.title, p.route
                ));
                let proof = p
                    .proof
                    .as_deref()
                    .map(|x| format!("proven by {x}"))
                    .unwrap_or_else(|| "proven".into());
                let where_ = if p.where_.is_empty() {
                    String::new()
                } else {
                    format!("{} · ", p.where_)
                };
                lines.push(format!("  {where_}{proof}"));
            } else if let Some(c) = &v.chain {
                lines.push(format!("PROVEN AND FIXED — {} (attack chain)", c.title));
            }
            lines.push(replay);
            lines.join("\n")
        }
        Status::ProvenNotFixed => {
            let what = match (&v.proven, &v.chain) {
                (Some(p), _) => format!("{} on {}", p.title, p.route),
                (None, Some(c)) => c.title.clone(),
                _ => "a finding".into(),
            };
            format!("PROVEN, NOT FIXED — {what}\n{replay}")
        }
        Status::NotProven => {
            format!("NOT PROVEN — no exploitable finding was proven on this run\n{replay}")
        }
        Status::ReasonOnly => format!("NOT RUN — reasoning only, nothing was executed\n{replay}"),
        Status::Unsupported => format!("NOT SUPPORTED — this stack is not supported yet\n{replay}"),
        Status::Error => {
            let msg = v.error.as_deref().unwrap_or("the run failed");
            format!("ERROR — {msg}\n{replay}")
        }
    }
}
