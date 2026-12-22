//! Offline proof-receipt verification, at parity with `backend/proofpatch/receipt.py`.
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::worker::{CliError, Worker};

pub const SCHEMA: &str = "proofpatch.receipt/1";
const CONTEXT: &[u8] = b"proofpatch-receipt-v1\n";
const MAX_FILE: u64 = 20_000_000;
const MAX_ENTRIES: usize = 8;

#[derive(Debug, Clone)]
pub struct Verified {
    pub key_id: String,
    pub receipt: Value,
}

fn err(msg: impl Into<String>) -> CliError {
    CliError::Receipt(msg.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key_id_of(key: &VerifyingKey) -> String {
    hex(&Sha256::digest(key.as_bytes()))[..16].to_string()
}

fn unreadable() -> CliError {
    err("not a readable proofpatch receipt")
}

/// An Ed25519 SubjectPublicKeyInfo PEM ("-----BEGIN PUBLIC KEY-----"): 12-byte DER prefix + 32-byte key.
fn parse_public_key_pem(pem: &str) -> Result<VerifyingKey, CliError> {
    let bad = || err("that is not a PEM public key");
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = STANDARD.decode(body).map_err(|_| bad())?;
    const SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if der.len() != SPKI_PREFIX.len() + 32 || der[..SPKI_PREFIX.len()] != SPKI_PREFIX {
        return Err(bad());
    }
    let raw: [u8; 32] = der[SPKI_PREFIX.len()..].try_into().map_err(|_| bad())?;
    VerifyingKey::from_bytes(&raw).map_err(|_| bad())
}

/// Check a receipt bundle against one or more trusted Ed25519 public keys (PEM).
/// Nothing in the bundle is trusted before its signature and every file's hash check out.
pub fn verify_bundle(bundle: &[u8], keys_pem: &[String]) -> Result<Verified, CliError> {
    if keys_pem.is_empty() {
        return Err(err(
            "no public key to check against: pass --key with the key proofpatch publishes",
        ));
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bundle)).map_err(|_| unreadable())?;
    // zip's index deduplicates names, so ask the archive directly before enumerating.
    if zip.has_duplicate_names() {
        return Err(err("the bundle has duplicate or unexpected files"));
    }
    if zip.len() > MAX_ENTRIES {
        return Err(err("the bundle has duplicate or unexpected files"));
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|_| unreadable())?;
        let name = entry.name().map_err(|_| unreadable())?.into_owned();
        if files.contains_key(&name) {
            return Err(err("the bundle has duplicate or unexpected files"));
        }
        if entry.size() > MAX_FILE {
            return Err(err("a file in the bundle is too large to be a receipt"));
        }
        let mut data = Vec::new();
        (&mut entry)
            .take(MAX_FILE + 1)
            .read_to_end(&mut data)
            .map_err(|_| unreadable())?;
        if data.len() as u64 > MAX_FILE {
            return Err(err("a file in the bundle is too large to be a receipt"));
        }
        files.insert(name, data);
    }
    if files.len() != zip.len() {
        return Err(err("the bundle has duplicate or unexpected files"));
    }

    let doc_bytes = files
        .remove("receipt.json")
        .ok_or_else(|| err("not a proofpatch receipt: receipt.json is missing"))?;
    let sig_bytes = files
        .remove("receipt.sig")
        .ok_or_else(|| err("not a proofpatch receipt: receipt.sig is missing"))?;
    let sig: Value = serde_json::from_slice(&sig_bytes).map_err(|_| unreadable())?;
    if sig.get("alg").and_then(Value::as_str) != Some("Ed25519")
        || sig.get("signed").and_then(Value::as_str) != Some("receipt.json")
    {
        return Err(unreadable());
    }
    let kid = sig
        .get("key_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let raw_sig = sig
        .get("signature")
        .and_then(Value::as_str)
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(unreadable)?;
    let signature = Signature::from_slice(&raw_sig).map_err(|_| unreadable())?;

    let mut keys = Vec::new();
    for pem in keys_pem {
        keys.push(parse_public_key_pem(pem)?);
    }
    let key = keys
        .into_iter()
        .find(|k| key_id_of(k) == kid)
        .ok_or_else(|| err("signed with a key that is not trusted here"))?;
    let mut signed = CONTEXT.to_vec();
    signed.extend_from_slice(&doc_bytes);
    key.verify(&signed, &signature).map_err(|_| {
        err("the signature does not match: receipt.json was changed or not issued by proofpatch")
    })?;

    let receipt: Value = serde_json::from_slice(&doc_bytes).map_err(|_| unreadable())?;
    if receipt.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(err(
            "this receipt version is not supported; update proofpatch",
        ));
    }
    let listed = receipt
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| err("not a proofpatch receipt: files is missing"))?;
    let mut differ: Vec<&str> = listed
        .keys()
        .filter(|k| !files.contains_key(*k))
        .map(String::as_str)
        .chain(
            files
                .keys()
                .filter(|k| !listed.contains_key(*k))
                .map(String::as_str),
        )
        .collect();
    if !differ.is_empty() {
        differ.sort_unstable();
        return Err(err(format!(
            "files were added to or removed from the bundle: {}",
            differ.join(", ")
        )));
    }
    for (name, want) in listed {
        let want_sha = want.get("sha256").and_then(Value::as_str).unwrap_or("");
        if hex(&Sha256::digest(&files[name])) != want_sha {
            return Err(err(format!("{name} was changed after signing")));
        }
    }
    Ok(Verified {
        key_id: kid,
        receipt,
    })
}

/// `proofpatch verify <bundle> [--key <pem>]`: 0 valid, 1 invalid receipt, 2 unreadable input or worker.
pub async fn run_verify(
    bundle_path: &Path,
    key_path: Option<&Path>,
    worker: &Worker,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> i32 {
    let bundle = match std::fs::read(bundle_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err_out, "cannot read {}: {e}", bundle_path.display());
            return 2;
        }
    };
    let keys = match key_path {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(s) => vec![s],
            Err(e) => {
                let _ = writeln!(err_out, "cannot read key {}: {e}", p.display());
                return 2;
            }
        },
        None => match worker.public_key_pem().await {
            Ok(s) => vec![s],
            Err(e) => {
                let _ = writeln!(err_out, "{e}");
                return 2;
            }
        },
    };
    match verify_bundle(&bundle, &keys) {
        Ok(v) => {
            let r = &v.receipt;
            let title = r
                .pointer("/finding/title")
                .and_then(Value::as_str)
                .unwrap_or("finding");
            let route = r
                .pointer("/finding/route")
                .and_then(Value::as_str)
                .unwrap_or("");
            let proven_at = r.get("proven_at").and_then(Value::as_str).unwrap_or("");
            let fixed = r
                .pointer("/verdict/fixed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let outcome = r
                .pointer("/verdict/outcome")
                .and_then(Value::as_str)
                .unwrap_or(if fixed { "fixed" } else { "not fixed" });
            let written = writeln!(out, "VALID — {title} on {route}")
                .and_then(|_| {
                    writeln!(
                        out,
                        "  proven_at {proven_at} · {outcome} · key {}",
                        v.key_id
                    )
                })
                .and_then(|_| out.flush());
            match written {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(err_out, "could not write the result: {e}");
                    2
                }
            }
        }
        Err(CliError::Receipt(msg)) => {
            let _ = writeln!(err_out, "INVALID — {msg}");
            1
        }
        Err(e) => {
            let _ = writeln!(err_out, "{e}");
            2
        }
    }
}
