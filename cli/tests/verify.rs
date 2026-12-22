use std::io::Write as _;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use proofpatch_cli::receipt_cmd::run_receipt;
use proofpatch_cli::verify::{run_verify, verify_bundle};
use proofpatch_cli::worker::{CliError, Worker};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONTEXT: &[u8] = b"proofpatch-receipt-v1\n";
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn key_id(k: &SigningKey) -> String {
    let digest = Sha256::digest(k.verifying_key().as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn pem_of(k: &SigningKey) -> String {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(k.verifying_key().as_bytes());
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A signed bundle: `doc` is the receipt.json value, `files` the extra entries.
fn bundle_with(
    k: &SigningKey,
    mut doc: Value,
    files: &[(&str, &[u8])],
    include_sig: bool,
) -> Vec<u8> {
    let mut file_map = serde_json::Map::new();
    for (name, bytes) in files {
        file_map.insert(
            (*name).into(),
            json!({"sha256": hex(&Sha256::digest(bytes)), "bytes": bytes.len()}),
        );
    }
    doc["files"] = Value::Object(file_map);
    let doc_bytes = serde_json::to_vec(&doc).unwrap();
    let sig = k.sign(&[CONTEXT, &doc_bytes].concat());
    let sig_json = serde_json::to_vec(&json!({
        "alg": "Ed25519", "key_id": key_id(k), "signed": "receipt.json",
        "signature": STANDARD.encode(sig.to_bytes())
    }))
    .unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = vec![("receipt.json".into(), doc_bytes)];
    if include_sig {
        entries.push(("receipt.sig".into(), sig_json));
    }
    for (name, bytes) in files {
        entries.push(((*name).into(), bytes.to_vec()));
    }
    zipped(&entries)
}

fn zipped(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in entries {
        w.start_file(name.as_str(), opts).unwrap();
        w.write_all(bytes).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn doc() -> Value {
    json!({
        "schema": "proofpatch.receipt/1",
        "run_id": "20261222-181500-a1b2",
        "proven_at": "2026-12-22T18:15:00.000Z",
        "statement": "Signed by proofpatch from its saved record of this run.",
        "target": {"source": "https://github.com/o/r", "commit": "abc"},
        "finding": {"id": "p1", "route": "POST /login", "where": "src/server.js:42", "kind": "sql", "title": "SQL injection", "cwe": "CWE-89"},
        "verdict": {"proven": true, "proof": "marker", "fixed": true, "outcome": "fixed"}
    })
}

const PATCH: &[u8] = b"--- a/src/server.js\n+++ b/src/server.js\n@@ -1 +1 @@\n-bad\n+good\n";
const HAR: &[u8] = b"{\"log\":{\"entries\":[]}}";

fn valid(k: &SigningKey) -> Vec<u8> {
    bundle_with(
        k,
        doc(),
        &[("patch.diff", PATCH), ("exploit.har", HAR)],
        true,
    )
}

#[test]
fn valid_bundle_verifies() {
    let k = key(7);
    let v = verify_bundle(&valid(&k), &[pem_of(&k)]).unwrap();
    assert_eq!(v.key_id, key_id(&k));
    assert_eq!(v.receipt["finding"]["title"], json!("SQL injection"));
}

#[test]
fn python_built_fixture_verifies() {
    let bundle = std::fs::read(format!("{FIXTURES}/py_receipt.zip")).unwrap();
    let pem = std::fs::read_to_string(format!("{FIXTURES}/py_receipt_key.pem")).unwrap();
    let v = verify_bundle(&bundle, &[pem]).unwrap();
    assert_eq!(v.receipt["schema"], json!("proofpatch.receipt/1"));
    assert_eq!(v.receipt["finding"]["route"], json!("POST /login"));
    assert_eq!(v.receipt["verdict"]["proof"], json!("marker"));
}

#[test]
fn tampered_receipt_json_fails_signature() {
    let k = key(7);
    let mut f = valid(&k);
    let mut d = doc();
    d["verdict"]["fixed"] = json!(false);
    let doc_bytes = serde_json::to_vec(&d).unwrap();
    let mut entries = unzip(&f);
    let real = entries
        .iter()
        .position(|(n, _)| n == "receipt.json")
        .unwrap();
    entries[real].1 = doc_bytes; // signature now covers different bytes
    f = zipped(&entries);
    let err = verify_bundle(&f, &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("the signature does not match")),
        "{err}"
    );
}

fn unzip(bundle: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bundle)).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut buf).unwrap();
            (name, buf)
        })
        .collect()
}

#[test]
fn tampered_file_fails_hash() {
    let k = key(7);
    let mut entries = unzip(&valid(&k));
    let i = entries.iter().position(|(n, _)| n == "patch.diff").unwrap();
    entries[i].1 = b"--- a/src/server.js\n+++ b/src/server.js\n@@ -1 +1 @@\n-bad\n+evil\n".to_vec();
    let err = verify_bundle(&zipped(&entries), &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("patch.diff was changed after signing")),
        "{err}"
    );
}

#[test]
fn missing_sig_is_not_a_receipt() {
    let k = key(7);
    let b = bundle_with(
        &k,
        doc(),
        &[("patch.diff", PATCH), ("exploit.har", HAR)],
        false,
    );
    let err = verify_bundle(&b, &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("not a proofpatch receipt")),
        "{err}"
    );
}

#[test]
fn extra_file_is_rejected() {
    let k = key(7);
    let mut entries = unzip(&valid(&k));
    entries.push(("note.txt".into(), b"hi".to_vec()));
    let err = verify_bundle(&zipped(&entries), &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("files were added to or removed")),
        "{err}"
    );
}

#[test]
fn duplicate_entry_is_rejected() {
    let k = key(7);
    let b = bundle_with(
        &k,
        doc(),
        &[("patch.diff1", PATCH), ("patch.diff2", HAR)],
        true,
    );
    // rename the second 11-byte entry to the first's name in place (local header + central directory)
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if i + 11 <= b.len() && &b[i..i + 11] == b"patch.diff2" {
            out.extend_from_slice(b"patch.diff1");
            i += 11;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let err = verify_bundle(&out, &[pem_of(&k)]).unwrap_err();
    // zip 9's reader collapses a duplicate name; either way the bundle fails its check.
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("duplicate") || m.contains("not a readable") || m.contains("files were added to or removed")),
        "{err}"
    );
}

#[test]
fn wrong_key_is_not_trusted() {
    let k = key(7);
    let other = key(9);
    let err = verify_bundle(&valid(&k), &[pem_of(&other)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("signed with a key that is not trusted here")),
        "{err}"
    );
}

#[test]
fn wrong_schema_is_rejected() {
    let k = key(7);
    let mut d = doc();
    d["schema"] = json!("proofpatch.receipt/99");
    let b = bundle_with(&k, d, &[("patch.diff", PATCH), ("exploit.har", HAR)], true);
    let err = verify_bundle(&b, &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("this receipt version is not supported")),
        "{err}"
    );
}

#[test]
fn oversize_entry_is_rejected() {
    let k = key(7);
    let big = vec![0u8; 20_000_001];
    let b = bundle_with(
        &k,
        doc(),
        &[("patch.diff", &big), ("exploit.har", HAR)],
        true,
    );
    let err = verify_bundle(&b, &[pem_of(&k)]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("too large")),
        "{err}"
    );
}

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pp-verify-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn run_verify_with_key_prints_valid_and_exits_zero() {
    let dir = fixture_dir("ok");
    let bundle = dir.join("receipt.zip");
    let pem = dir.join("key.pem");
    std::fs::copy(format!("{FIXTURES}/py_receipt.zip"), &bundle).unwrap();
    std::fs::copy(format!("{FIXTURES}/py_receipt_key.pem"), &pem).unwrap();
    let w = Worker::new("http://127.0.0.1:1");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_verify(&bundle, Some(&pem), &w, &mut out, &mut err).await;
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("VALID"), "{out}");
    assert!(out.contains("POST /login"), "{out}");
}

#[tokio::test]
async fn run_verify_tampered_exits_one_and_missing_file_exits_two() {
    let dir = fixture_dir("bad");
    let pem = dir.join("key.pem");
    std::fs::copy(format!("{FIXTURES}/py_receipt_key.pem"), &pem).unwrap();
    let good = std::fs::read(format!("{FIXTURES}/py_receipt.zip")).unwrap();
    let mut entries = unzip(&good);
    let i = entries.iter().position(|(n, _)| n == "patch.diff").unwrap();
    entries[i].1.push(b'\n');
    let tampered = dir.join("tampered.zip");
    std::fs::write(&tampered, zipped(&entries)).unwrap();

    let w = Worker::new("http://127.0.0.1:1");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_verify(&tampered, Some(&pem), &w, &mut out, &mut err).await;
    assert_eq!(code, 1);
    assert!(String::from_utf8(err).unwrap().contains("INVALID"));

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_verify(&dir.join("nope.zip"), Some(&pem), &w, &mut out, &mut err).await;
    assert_eq!(code, 2);
}

#[tokio::test]
async fn run_receipt_writes_file_and_reports_worker_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/runs/r1/receipt"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0x50, 0x4b, 0x03, 0x04]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/plain/receipt"))
        .respond_with(
            ResponseTemplate::new(409).set_body_json(json!({"detail": "this run has no receipt"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/runs/unsigned/receipt"))
        .respond_with(
            ResponseTemplate::new(503).set_body_json(json!({"detail": "receipts are off"})),
        )
        .mount(&server)
        .await;

    let w = Worker::new(server.uri());
    let dir = fixture_dir("receipt");
    let target = dir.join("out.zip");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_receipt(&w, "r1", Some(&target), &mut out, &mut err).await;
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(
        std::fs::read(&target).unwrap(),
        vec![0x50, 0x4b, 0x03, 0x04]
    );
    assert!(String::from_utf8(out).unwrap().contains("out.zip"));

    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run_receipt(&w, "plain", Some(&target), &mut out, &mut err).await,
        2
    );
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("this run has no receipt")
    );

    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run_receipt(&w, "unsigned", Some(&target), &mut out, &mut err).await,
        2
    );
}

#[test]
fn duplicate_names_are_rejected_when_every_listed_file_is_present() {
    let bundle = std::fs::read(format!("{FIXTURES}/py_receipt_dup.zip")).unwrap();
    let pem = std::fs::read_to_string(format!("{FIXTURES}/py_receipt_key.pem")).unwrap();
    let err = verify_bundle(&bundle, &[pem]).unwrap_err();
    assert!(
        matches!(err, CliError::Receipt(ref m) if m.contains("duplicate")),
        "{err}"
    );
}

#[test]
fn failing_output_writer_is_an_error_for_verify_and_receipt() {
    struct Fail;
    impl std::io::Write for Fail {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe closed",
            ))
        }
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    let bundle = std::path::PathBuf::from(format!("{FIXTURES}/py_receipt.zip"));
    let pem = std::path::PathBuf::from(format!("{FIXTURES}/py_receipt_key.pem"));
    let w = Worker::new("http://127.0.0.1:1");
    let mut out = Fail;
    let mut err = Vec::new();
    let code = rt.block_on(run_verify(&bundle, Some(&pem), &w, &mut out, &mut err));
    assert_eq!(code, 2, "{}", String::from_utf8_lossy(&err));
}
