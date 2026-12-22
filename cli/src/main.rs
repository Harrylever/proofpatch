use std::io::Write;

use clap::{Parser, Subcommand};

use proofpatch_cli::prove::{ProveOptions, run as run_prove};
use proofpatch_cli::worker::{resolve_site, resolve_worker};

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
    };
    let _ = out.flush();
    let _ = err.flush();
    std::process::exit(code);
}
