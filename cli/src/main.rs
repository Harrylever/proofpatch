use std::io::Write;

use clap::{Parser, Subcommand};

use std::path::PathBuf;

use proofpatch_cli::mcp;
use proofpatch_cli::prove::{ProveOptions, run as run_prove};
use proofpatch_cli::receipt_cmd::run_receipt;
use proofpatch_cli::verify::run_verify;
use proofpatch_cli::worker::{Worker, resolve_site, resolve_worker};

#[derive(Parser)]
#[command(
    name = "proofpatch",
    version,
    about = "Prove a flaw in a repo on the proofpatch worker: find, exploit, patch, re-fire."
)]
struct Cli {
    /// Worker URL (default: PROOFPATCH_WORKER, then the public worker)
    #[arg(long, global = true)]
    worker: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Submit a repo (public GitHub URL) or a code snippet and print the verdict
    Prove {
        /// Public GitHub URL (or a local folder when pointing at a local worker)
        source: Option<String>,
        /// Send a code snippet instead of a repo (reasoning only, never executed)
        #[arg(long)]
        code: Option<String>,
        /// full (exploit in the sandbox) or reason (map, triage, proposed proof)
        #[arg(long, default_value = "full")]
        mode: String,
        /// Seconds to wait for the run (default 1200)
        #[arg(long, default_value_t = 1200)]
        timeout: u64,
        /// Print the verdict as JSON only
        #[arg(long)]
        json: bool,
        /// Print only the verdict
        #[arg(long)]
        quiet: bool,
        /// Print model calls as they happen
        #[arg(long)]
        verbose: bool,
    },
    /// Check a proof receipt zip offline (signature and file hashes)
    Verify {
        /// The downloaded receipt .zip
        bundle: PathBuf,
        /// Public key PEM to check against (default: the key the worker publishes)
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Run a stdio MCP server exposing prove, get_run, verify_receipt and health to coding agents
    Mcp,
    /// Download a run's signed receipt zip
    Receipt {
        /// The run id
        run_id: String,
        /// Where to write the zip (default: receipt-<run_id>.zip)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let worker = resolve_worker(cli.worker.as_deref());
    let site = resolve_site();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let code = match cli.cmd {
        Cmd::Prove {
            source,
            code,
            mode,
            timeout,
            json,
            quiet,
            verbose,
        } => {
            run_prove(
                ProveOptions {
                    source,
                    code,
                    mode,
                    timeout_s: timeout,
                    json,
                    quiet,
                    verbose,
                    worker,
                    site,
                },
                &mut out,
                &mut err,
            )
            .await
        }
        Cmd::Verify { bundle, key } => {
            let w = Worker::new(&worker);
            run_verify(&bundle, key.as_deref(), &w, &mut out, &mut err).await
        }
        Cmd::Mcp => match mcp::serve(Worker::new(&worker), site).await {
            Ok(()) => 0,
            Err(e) => {
                let _ = writeln!(err, "mcp server failed: {e}");
                1
            }
        },
        Cmd::Receipt { run_id, output } => {
            let w = Worker::new(&worker);
            run_receipt(&w, &run_id, output.as_deref(), &mut out, &mut err).await
        }
    };
    let _ = out.flush();
    let _ = err.flush();
    std::process::exit(code);
}
