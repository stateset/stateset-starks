//! Exercise legacy export commands as subprocesses, including both output streams.

use std::fs;
use std::process::{Command, Output};
use uuid::Uuid;

const AMOUNT: &str = "73194826";
const MARKER: &str = "SYNTHETIC_PRIVATE_MARKER";

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ves-stark"))
        .args(args)
        .env_remove("STATESET_API_KEY")
        .env("VES_STARK_EXPERIMENTAL_BATCH", "1")
        .output()
        .unwrap()
}

fn assert_denied(args: &[&str]) {
    let result = cli(args);
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(error.contains("--allow-amount-disclosure is required"));
    assert!(error.contains("confidential proofs are unavailable"));
    assert!(!error.contains(AMOUNT));
    assert!(!error.contains(MARKER));
}

#[test]
fn proof_exports_require_consent_before_input_or_output() {
    let path = std::env::temp_dir().join(format!("ves-export-{}", Uuid::new_v4()));
    let target = path.to_str().unwrap();
    assert_denied(&["prove", "--amount", AMOUNT, "--limit", "90000000"]);
    assert_denied(&[
        "prove",
        "--amount",
        MARKER,
        "--limit",
        "1",
        "--json",
        "--inputs",
        MARKER,
        "--output",
        target,
    ]);
    assert_denied(&[
        "prove-submit",
        "--event-id",
        "00000000-0000-0000-0000-000000000001",
        "--amount",
        AMOUNT,
        "--limit",
        "90000000",
    ]);
    assert_denied(&["batch-prove", "--events", MARKER, "--output", target]);
    assert_denied(&["sequencer", "--output-dir", target]);
    assert!(!path.exists());
}

#[test]
fn disclosure_opt_in_does_not_echo_invalid_or_noncompliant_amounts() {
    for amount in [AMOUNT, MARKER] {
        let result = cli(&[
            "prove",
            "--allow-amount-disclosure",
            "--amount",
            amount,
            "--limit",
            "1",
        ]);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(error.contains("Amount must be"));
        assert!(!error.contains(amount));
    }
}

#[test]
fn disclosed_file_is_restricted_and_never_replaced() {
    let path = std::env::temp_dir().join(format!("ves-proof-{}", Uuid::new_v4()));
    let args = [
        "prove",
        "--allow-amount-disclosure",
        "--amount",
        AMOUNT,
        "--limit",
        "90000000",
        "--output",
        path.to_str().unwrap(),
    ];
    let result = cli(&args);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains(AMOUNT));
    let original = fs::read(&path).unwrap();
    assert!(!original.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }

    let retry = cli(&args);
    assert!(!retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stderr).contains("Cannot create"));
    assert!(retry.stdout.is_empty());
    assert_eq!(fs::read(&path).unwrap(), original);
    fs::remove_file(&path).unwrap();
}
