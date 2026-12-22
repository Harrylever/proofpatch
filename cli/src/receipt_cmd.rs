//! `proofpatch receipt <run_id> [-o <file>]`: download a run's signed receipt zip.
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::worker::Worker;

pub async fn run_receipt(
    worker: &Worker,
    run_id: &str,
    output: Option<&Path>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let bytes = match worker.receipt(run_id).await {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 2;
        }
    };
    let path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(format!("receipt-{run_id}.zip")));
    match std::fs::write(&path, &bytes) {
        Ok(()) => match writeln!(out, "{}", path.display()).and_then(|_| out.flush()) {
            Ok(()) => 0,
            Err(e) => {
                let _ = writeln!(err, "could not write the path: {e}");
                2
            }
        },
        Err(e) => {
            let _ = writeln!(err, "cannot write {}: {e}", path.display());
            2
        }
    }
}
