use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use uuid::Uuid;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("ves-commerce-cli-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut args = args.to_vec();
    if args.get(1).is_some_and(|c| *c == "prove" || *c == "verify") {
        args.push("--allow-amount-disclosure");
        if args[1] == "verify" {
            args.push("--allow-unsigned-approval");
        }
    }
    raw_cli(&args, stdin)
}

fn raw_cli(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ves-stark"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(bytes) = stdin {
        if let Err(error) = child.stdin.take().unwrap().write_all(bytes) {
            // Fail-closed commands can exit before reading their untrusted input.
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}

#[test]
fn confidential_commands_reject_before_reading_amounts() {
    let result = raw_cli(
        &[
            "commerce",
            "prove",
            "--request",
            "missing",
            "--amount-file",
            "-",
            "--output-dir",
            "unused",
        ],
        None,
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("confidential proofs are unavailable"));
    assert!(result.stdout.is_empty());
}

#[test]
fn signed_refund_cli_lifecycle_persists_and_rejects_replay() {
    signed_refund_lifecycle(false);
}

#[test]
fn failed_refund_cli_requires_signed_compensation() {
    signed_refund_lifecycle(true);
}

fn signed_refund_lifecycle(compensate: bool) {
    use ed25519_dalek::SigningKey;
    let scratch = Scratch::new();
    let state_path = scratch.0.join("capture.json");
    let db = scratch.0.join("refunds.db");
    let bundle = scratch.0.join("refund");
    let authority_path = scratch.0.join("authority.json");
    let seed_path = scratch.0.join("seed.hex");
    let signed_path = scratch.0.join("signed.json");
    let tenant = "00000000-0000-0000-0000-000000000001";
    let store = "00000000-0000-0000-0000-000000000002";
    fs::write(
        &state_path,
        serde_json::to_vec(&json!({
            "tenantId": tenant, "storeId": store, "captureId": "cap-1", "currency": "USD",
            "decimalPlaces": 2, "captured": "10000", "refunded": "0", "version": "0"
        }))
        .unwrap(),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = SigningKey::from_bytes(&[7; 32]);
    fs::write(&seed_path, hex::encode([7; 32])).unwrap();
    fs::write(&authority_path, serde_json::to_vec(&json!({
        "keyId":"test-key", "publicKey": key.verifying_key().to_bytes(), "tenantId": tenant,
        "storeId": store, "policyVersion": "1", "notBefore": (now-60).to_string(), "expiresAt": (now+7200).to_string(), "revoked": false
    })).unwrap()).unwrap();
    let success = |args: &[&str], stdin: Option<&[u8]>| -> Value {
        let result = raw_cli(args, stdin);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&result.stdout).unwrap()
    };
    success(
        &[
            "commerce",
            "capture-import",
            "--state",
            path(&state_path),
            "--ledger",
            path(&db),
        ],
        None,
    );
    success(
        &[
            "commerce",
            "refund-prove",
            "--allow-amount-disclosure",
            "--proof-format",
            if compensate { "compact" } else { "json" },
            "--ledger",
            path(&db),
            "--tenant-id",
            tenant,
            "--store-id",
            store,
            "--capture-id",
            "cap-1",
            "--event-id",
            "00000000-0000-0000-0000-000000000003",
            "--sequence-number",
            "1",
            "--amount-file",
            "-",
            "--output-dir",
            path(&bundle),
        ],
        Some(b"4242"),
    );
    let unsigned = bundle.join("approval.json");
    let proof = bundle.join("proof.json");
    let proof_bytes = fs::read(&proof).unwrap();
    let proof_stdin = compensate.then_some(proof_bytes.as_slice());
    success(
        &[
            "commerce",
            "sign-approval",
            "--approval",
            path(&unsigned),
            "--authority",
            path(&authority_path),
            "--secret-key-file",
            path(&seed_path),
            "--expires-at",
            &(now + 600).to_string(),
            "--output",
            path(&signed_path),
        ],
        None,
    );
    let apply_args = [
        "commerce",
        "refund-apply",
        "--allow-amount-disclosure",
        "--ledger",
        path(&db),
        "--proof",
        if compensate { "-" } else { path(&proof) },
        "--approval",
        path(&signed_path),
        "--authority",
        path(&authority_path),
    ];
    let execution = success(&apply_args, proof_stdin);
    assert_eq!(execution["amount"], "4242");
    assert!(!raw_cli(&apply_args, proof_stdin).status.success());
    let pending = success(&["commerce", "refund-pending", "--ledger", path(&db)], None);
    assert_eq!(pending.as_array().unwrap().len(), 1);
    let key = execution["idempotencyKey"].as_str().unwrap();
    let claim_args = [
        "commerce",
        "refund-claim",
        "--ledger",
        path(&db),
        "--lease-seconds",
        "60",
        "--limit",
        "1",
    ];
    let first_claim = success(&claim_args, None);
    let first_token = first_claim[0]["leaseToken"].as_str().unwrap();
    assert!(success(&claim_args, None).as_array().unwrap().is_empty());
    success(
        &[
            "commerce",
            "refund-retry",
            "--ledger",
            path(&db),
            "--idempotency-key",
            key,
            "--lease-token",
            first_token,
            "--retry-after-seconds",
            "0",
            "--reason",
            "provider timeout",
        ],
        None,
    );
    let claim = success(&claim_args, None);
    let token = claim[0]["leaseToken"].as_str().unwrap();
    assert_ne!(first_token, token);
    assert_eq!(claim[0]["attempts"], "2");
    assert!(!raw_cli(
        &[
            "commerce",
            "refund-complete",
            "--ledger",
            path(&db),
            "--idempotency-key",
            key,
            "--lease-token",
            first_token,
            "--provider-reference",
            "obsolete-worker"
        ],
        None
    )
    .status
    .success());
    if compensate {
        success(
            &[
                "commerce",
                "refund-fail",
                "--ledger",
                path(&db),
                "--idempotency-key",
                key,
                "--lease-token",
                token,
                "--definitive-failure-reference",
                "provider-declined-1",
            ],
            None,
        );
        let recovery = scratch.0.join("recovery");
        success(
            &[
                "commerce",
                "refund-compensation-prepare",
                "--ledger",
                path(&db),
                "--idempotency-key",
                key,
                "--event-id",
                "00000000-0000-0000-0000-000000000004",
                "--sequence-number",
                "2",
                "--output-dir",
                path(&recovery),
            ],
            None,
        );
        let approval = recovery.join("approval.json");
        let compensation = recovery.join("compensation.json");
        let signed = recovery.join("signed.json");
        success(
            &[
                "commerce",
                "sign-approval",
                "--approval",
                path(&approval),
                "--authority",
                path(&authority_path),
                "--secret-key-file",
                path(&seed_path),
                "--expires-at",
                &(now + 600).to_string(),
                "--output",
                path(&signed),
            ],
            None,
        );
        let args = [
            "commerce",
            "refund-compensation-apply",
            "--allow-amount-disclosure",
            "--ledger",
            path(&db),
            "--compensation",
            path(&compensation),
            "--approval",
            path(&signed),
            "--authority",
            path(&authority_path),
        ];
        success(&args, None);
        assert!(!raw_cli(&args, None).status.success());
        assert!(success(&claim_args, None).as_array().unwrap().is_empty());
        let ledger = ves_stark_commerce::ledger::RefundLedger::open(&db).unwrap();
        let state = ledger
            .state(tenant.parse().unwrap(), store.parse().unwrap(), "cap-1")
            .unwrap();
        assert_eq!(state.refunded, 0);
        assert_eq!(state.version, 2);
        return;
    }
    success(
        &[
            "commerce",
            "refund-complete",
            "--ledger",
            path(&db),
            "--idempotency-key",
            execution["idempotencyKey"].as_str().unwrap(),
            "--lease-token",
            token,
            "--provider-reference",
            "test-provider-1",
        ],
        None,
    );
    assert!(
        success(&["commerce", "refund-pending", "--ledger", path(&db)], None)
            .as_array()
            .unwrap()
            .is_empty()
    );
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn write_request(dir: &Path) -> PathBuf {
    let file = dir.join("request.json");
    fs::write(&file, include_bytes!("../examples/refund-request.json")).unwrap();
    file
}

#[test]
fn prove_and_verify_commands_enforce_independent_approval() {
    let scratch = Scratch::new();
    let request = write_request(&scratch.0);
    let bundle = scratch.0.join("bundle");
    let result = cli(
        &[
            "commerce",
            "prove",
            "--request",
            path(&request),
            "--amount-file",
            "-",
            "--output-dir",
            path(&bundle),
        ],
        Some(b"4242\n"),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(summary["proofPath"], json!(bundle.join("proof.json")));
    assert!(!String::from_utf8_lossy(&result.stderr).contains("4242"));
    let proof = bundle.join("proof.json");
    let approval = bundle.join("approval.json");
    let proof_bytes = fs::read(&proof).unwrap();
    let record: Value = serde_json::from_slice(&proof_bytes).unwrap();
    assert!(record.get("amount").is_none());
    assert!(record.get("salt").is_none());
    assert!(record["publicInputs"]["amountBindingHash"].is_null());

    // Move the approval to a separate trusted record, leaving only the proof
    // in the submission directory. Production must authenticate this storage.
    let trusted = scratch.0.join("trusted-approval.json");
    fs::rename(&approval, &trusted).unwrap();
    let verified = cli(
        &[
            "commerce",
            "verify",
            "--proof",
            "-",
            "--approval",
            path(&trusted),
        ],
        Some(&proof_bytes),
    );
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let report: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["valid"], true);
    assert_eq!(report["currency"], "USD");
    assert_eq!(report["cap"], "5000");

    let mut changed: Value = serde_json::from_slice(&fs::read(&trusted).unwrap()).unwrap();
    changed["request"]["currency"] = json!("EUR");
    fs::write(&trusted, serde_json::to_vec(&changed).unwrap()).unwrap();
    let rejected = cli(
        &[
            "commerce",
            "verify",
            "--proof",
            path(&proof),
            "--approval",
            path(&trusted),
        ],
        None,
    );
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());

    changed["request"]["currency"] = json!("USD");
    fs::write(&trusted, serde_json::to_vec(&changed).unwrap()).unwrap();
    let mut corrupted = record;
    corrupted["proofBytes"][0] = json!(corrupted["proofBytes"][0].as_u64().unwrap() ^ 255);
    fs::write(&proof, serde_json::to_vec(&corrupted).unwrap()).unwrap();
    assert!(!cli(
        &[
            "commerce",
            "verify",
            "--proof",
            path(&proof),
            "--approval",
            path(&trusted),
        ],
        None
    )
    .status
    .success());

    // An approval cannot silently be inferred from the proof bundle.
    assert!(!cli(&["commerce", "verify", "--proof", path(&proof)], None)
        .status
        .success());
}

#[test]
fn rejects_bad_amounts_and_keeps_existing_output_untouched() {
    let scratch = Scratch::new();
    let request = write_request(&scratch.0);
    let bundle = scratch.0.join("bundle");
    for amount in ["4242.50", "-4242", "5001", "18446744073709551616"] {
        let result = cli(
            &[
                "commerce",
                "prove",
                "--request",
                path(&request),
                "--amount-file",
                "-",
                "--output-dir",
                path(&bundle),
            ],
            Some(amount.as_bytes()),
        );
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(amount));
        assert!(!bundle.exists());
    }
    fs::create_dir(&bundle).unwrap();
    let sentinel = bundle.join("proof.json");
    fs::write(&sentinel, b"existing proof").unwrap();
    let amount = scratch.0.join("private-amount.txt");
    fs::write(&amount, b"4242").unwrap();
    let result = cli(
        &[
            "commerce",
            "prove",
            "--request",
            path(&request),
            "--amount-file",
            path(&amount),
            "--output-dir",
            path(&bundle),
        ],
        None,
    );
    assert!(!result.status.success());
    assert_eq!(fs::read(&sentinel).unwrap(), b"existing proof");
    assert!(!bundle.join("approval.json").exists());
}

#[test]
fn oversized_context_is_rejected_before_proving() {
    let scratch = Scratch::new();
    let request = scratch.0.join("oversized.json");
    fs::write(&request, vec![b' '; 16 * 1024 + 1]).unwrap();
    let bundle = scratch.0.join("bundle");
    let result = cli(
        &[
            "commerce",
            "prove",
            "--request",
            path(&request),
            "--amount-file",
            "-",
            "--output-dir",
            path(&bundle),
        ],
        None,
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("byte limit"));
    assert!(!bundle.exists());
}

#[test]
fn compact_cap_cli_roundtrip_rejects_tampered_and_future_envelopes() {
    let scratch = Scratch::new();
    let request = write_request(&scratch.0);
    let bundle = scratch.0.join("compact");
    let output = cli(
        &[
            "commerce",
            "prove",
            "--request",
            path(&request),
            "--amount-file",
            "-",
            "--output-dir",
            path(&bundle),
            "--proof-format",
            "compact",
        ],
        Some(b"4242"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let approval = bundle.join("approval.json");
    let bytes = fs::read(bundle.join("proof.json")).unwrap();
    let envelope: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(envelope["format"], "stateset-commerce-proof");
    assert_eq!(envelope["version"], 1);
    let args = [
        "commerce",
        "verify",
        "--proof",
        "-",
        "--approval",
        path(&approval),
    ];
    assert!(cli(&args, Some(&bytes)).status.success());
    let mut altered = envelope.clone();
    altered["version"] = json!(2);
    assert!(!cli(&args, Some(&serde_json::to_vec(&altered).unwrap()))
        .status
        .success());
    altered = envelope;
    altered["proof"]["publicInputs"]["sequenceNumber"] = json!("999");
    assert!(!cli(&args, Some(&serde_json::to_vec(&altered).unwrap()))
        .status
        .success());
    // Decoding support must not bypass the existing disclosure gate.
    assert!(!raw_cli(&args, Some(&bytes)).status.success());
}
