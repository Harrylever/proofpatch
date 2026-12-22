//! `proofpatch prove`: submit a run, stream its steps, print the verdict and an exit code.
use std::io::Write;
use std::time::Duration;

use eventsource_stream::Eventsource;
use futures_util::StreamExt;
use serde_json::Value;
use tokio::time::{Instant, sleep, timeout_at};

use crate::verdict::{Status, Verdict, build, exit_code, render_text};
use crate::worker::{CliError, RunResponse, Worker, replay_url};

pub struct ProveOptions {
    pub source: Option<String>,
    pub code: Option<String>,
    pub mode: String,
    pub timeout_s: u64,
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub worker: String,
    pub site: String,
}

#[derive(Debug)]
pub enum StreamEnd {
    /// The run finished; the response is carried when polling already fetched it.
    Done(Option<Box<RunResponse>>),
    Error(String),
    Timeout,
}

#[allow(clippy::large_enum_variant)]
pub enum WaitOutcome {
    Finished(Verdict),
    Running,
}

fn deadline_for(seconds: u64) -> Instant {
    Instant::now() + Duration::from_secs(seconds.max(1))
}

/// Stream the run's SSE events until `done`/`error`, reconnecting with `Last-Event-ID` after a drop
/// so a terminal event that landed while the stream was closed is not lost. Between reconnects,
/// `GET /runs/{id}` is polled and its response carried out, so a finished run needs no second fetch.
/// One deadline bounds connecting, streaming, polling and sleeping.
pub async fn stream_steps<F: FnMut(&str, &Value)>(
    worker: &Worker,
    run_id: &str,
    deadline: Instant,
    on_step: &mut F,
) -> Result<StreamEnd, CliError> {
    let mut last_id: Option<i64> = None;
    loop {
        if Instant::now() >= deadline {
            return Ok(StreamEnd::Timeout);
        }
        let url = worker.events_url(run_id);
        let mut req = worker
            .stream_client()
            .get(&url)
            .header("accept", "text/event-stream");
        if let Some(id) = last_id {
            req = req.header("last-event-id", id.to_string());
        }
        match timeout_at(deadline, req.send()).await {
            Err(_) => return Ok(StreamEnd::Timeout),
            Ok(Err(_)) => {} // unreachable stream: fall through to polling
            Ok(Ok(resp)) if resp.status().is_success() => {
                let mut events = resp.bytes_stream().eventsource();
                loop {
                    match timeout_at(deadline, events.next()).await {
                        Err(_) => return Ok(StreamEnd::Timeout),
                        Ok(None) => break,
                        Ok(Some(Err(_))) => break,
                        Ok(Some(Ok(ev))) => {
                            if let Ok(id) = ev.id.parse::<i64>() {
                                last_id = Some(id);
                            }
                            let name = if ev.event.is_empty() {
                                "message"
                            } else {
                                ev.event.as_str()
                            };
                            let data: Value = serde_json::from_str(&ev.data).unwrap_or(Value::Null);
                            match name {
                                "done" => return Ok(StreamEnd::Done(None)),
                                "error" => {
                                    let msg = data
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .unwrap_or("the run failed")
                                        .to_string();
                                    return Ok(StreamEnd::Error(msg));
                                }
                                other => on_step(other, &data),
                            }
                        }
                    }
                }
            }
            Ok(Ok(_)) => {} // non-2xx stream response: check the run below
        }
        match timeout_at(deadline, worker.get_run(run_id)).await {
            Err(_) => return Ok(StreamEnd::Timeout),
            Ok(Ok(Some(resp))) => return Ok(StreamEnd::Done(Some(Box::new(resp)))),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => return Err(e),
        }
        if timeout_at(deadline, sleep(Duration::from_secs(2)))
            .await
            .is_err()
        {
            return Ok(StreamEnd::Timeout);
        }
    }
}

/// The finished run's verdict, using the carried response or fetching it inside the deadline.
async fn finish(
    worker: &Worker,
    site: &str,
    run_id: &str,
    deadline: Instant,
    carried: Option<Box<RunResponse>>,
) -> Result<Verdict, CliError> {
    if let Some(resp) = carried {
        return Ok(build(run_id, site, &resp));
    }
    match timeout_at(deadline, worker.get_run(run_id)).await {
        Err(_) => Err(CliError::Network(format!(
            "timed out waiting for run {run_id}'s result"
        ))),
        Ok(Ok(Some(resp))) => Ok(build(run_id, site, &resp)),
        Ok(Ok(None)) => Err(CliError::Network(format!(
            "run {run_id} finished without a saved result"
        ))),
        Ok(Err(e)) => Err(e),
    }
}

async fn error_verdict(
    worker: &Worker,
    site: &str,
    run_id: &str,
    message: &str,
    deadline: Instant,
) -> Verdict {
    match timeout_at(deadline, worker.get_run(run_id)).await {
        Ok(Ok(Some(resp))) => build(run_id, site, &resp),
        _ => Verdict {
            run_id: run_id.to_string(),
            replay_url: replay_url(site, run_id),
            source: String::new(),
            mode: "full".into(),
            status: Status::Error,
            proven: None,
            chain: None,
            fixed: false,
            findings: 0,
            leads: 0,
            patch_diff: None,
            report_summary: None,
            error: Some(message.to_string()),
        },
    }
}

/// Wait up to `wait_s` seconds for a run to finish (used by the MCP tools).
pub async fn wait_for_verdict(
    worker: &Worker,
    site: &str,
    run_id: &str,
    wait_s: u64,
) -> Result<WaitOutcome, CliError> {
    let deadline = deadline_for(wait_s);
    let mut ignore = |_: &str, _: &Value| {};
    match stream_steps(worker, run_id, deadline, &mut ignore).await? {
        StreamEnd::Timeout => Ok(WaitOutcome::Running),
        StreamEnd::Error(msg) => Ok(WaitOutcome::Finished(
            error_verdict(worker, site, run_id, &msg, deadline).await,
        )),
        StreamEnd::Done(carried) => match finish(worker, site, run_id, deadline, carried).await {
            Ok(v) => Ok(WaitOutcome::Finished(v)),
            Err(CliError::Network(msg)) if msg.starts_with("timed out") => Ok(WaitOutcome::Running),
            Err(e) => Err(e),
        },
    }
}

fn emit(v: &Verdict, json: bool, out: &mut dyn Write) -> std::io::Result<()> {
    let text = if json {
        serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())
    } else {
        render_text(v)
    };
    writeln!(out, "{text}")?;
    out.flush()
}

pub async fn run(opts: ProveOptions, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let (source, code, mode) = match (opts.source.as_deref(), opts.code.as_deref()) {
        (Some(_), Some(_)) => {
            let _ = writeln!(
                err,
                "usage: pass either a source (repo URL) or --code, not both"
            );
            return 2;
        }
        (None, None) => {
            let _ = writeln!(err, "usage: pass a source (repo URL) or --code <snippet>");
            return 2;
        }
        (Some(s), None) if s.trim().is_empty() => {
            let _ = writeln!(err, "usage: source is empty");
            return 2;
        }
        (None, Some(c)) if c.trim().is_empty() => {
            let _ = writeln!(err, "usage: code is empty");
            return 2;
        }
        (Some(s), None) => (Some(s.trim()), None, opts.mode.as_str()),
        (None, Some(c)) => (None, Some(c), "reason"),
    };

    let worker = Worker::new(&opts.worker);
    let site = opts.site.as_str();
    let submitted = match worker.submit(source, code, mode).await {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 2;
        }
    };
    let run_id = submitted.run_id;
    let (json, quiet, verbose) = (opts.json, opts.quiet, opts.verbose);
    if !json && !quiet {
        let _ = writeln!(err, "run {run_id} started ({mode})");
    }

    let mut on_step = |name: &str, data: &Value| {
        if json || quiet {
            return;
        }
        match name {
            "step" => {
                let step = data.get("step").and_then(Value::as_str).unwrap_or("step");
                let status = data.get("status").and_then(Value::as_str).unwrap_or("");
                let note = data
                    .get("reason")
                    .and_then(Value::as_str)
                    .or_else(|| data.get("error").and_then(Value::as_str));
                match note {
                    Some(n) => {
                        let _ = writeln!(err, "  {step} {status} — {n}");
                    }
                    None => {
                        let _ = writeln!(err, "  {step} {status}");
                    }
                }
            }
            "model" if verbose => {
                let model = data.get("model").and_then(Value::as_str).unwrap_or("model");
                let step = data.get("step").and_then(Value::as_str).unwrap_or("step");
                let _ = writeln!(err, "  model {model} ({step})");
            }
            _ => {}
        }
    };

    let deadline = deadline_for(opts.timeout_s);
    let end = match stream_steps(&worker, &run_id, deadline, &mut on_step).await {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 2;
        }
    };

    let verdict = match end {
        StreamEnd::Timeout => {
            let _ = writeln!(
                err,
                "timed out after {}s waiting for run {run_id}",
                opts.timeout_s
            );
            let _ = writeln!(err, "replay: {}", replay_url(site, &run_id));
            return 2;
        }
        StreamEnd::Error(msg) => {
            let v = error_verdict(&worker, site, &run_id, &msg, deadline).await;
            return match emit(&v, json, out) {
                Ok(()) => 1,
                Err(e) => {
                    let _ = writeln!(err, "could not write the verdict: {e}");
                    2
                }
            };
        }
        StreamEnd::Done(carried) => match finish(&worker, site, &run_id, deadline, carried).await {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(err, "{e}");
                let _ = writeln!(err, "replay: {}", replay_url(site, &run_id));
                return 2;
            }
        },
    };
    match emit(&verdict, json, out) {
        Ok(()) => exit_code(&verdict),
        Err(e) => {
            let _ = writeln!(err, "could not write the verdict: {e}");
            2
        }
    }
}
