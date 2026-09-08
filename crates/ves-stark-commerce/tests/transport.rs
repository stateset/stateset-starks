use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::sync::OnceLock;
use uuid::Uuid;
use ves_stark_commerce::{
    approval::{ApprovalAuthority, ApprovalTerms, SignedApproval},
    refund::{prove_refund_disclosed, RefundProof, RefundState},
    transport::{TransportError, MAX_COMPACT_JSON_BYTES, MAX_PROOF_JSON_BYTES},
    CommerceProof,
};
use ves_stark_verifier::MAX_PROOF_SIZE;

struct Seed {
    proof: RefundProof,
    signed: SignedApproval,
    authority: ApprovalAuthority,
}
fn seed() -> &'static Seed {
    static SEED: OnceLock<Seed> = OnceLock::new();
    SEED.get_or_init(|| {
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/commerce-v2.json")).unwrap();
        let state: RefundState = serde_json::from_value(fixture["state"].clone()).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let authority = ApprovalAuthority {
            key_id: "transport-test".into(),
            public_key: key.verifying_key().to_bytes(),
            tenant_id: state.tenant_id,
            store_id: state.store_id,
            policy_version: 1,
            not_before: 0,
            expires_at: u64::MAX,
            revoked: false,
        };
        let (proof, approval) = prove_refund_disclosed(
            state,
            9007199254740993,
            Uuid::parse_str("11111113-2222-4333-8444-555555555553").unwrap(),
            u64::MAX,
        )
        .unwrap();
        let signed = SignedApproval::sign(
            ApprovalTerms {
                approval,
                key_id: authority.key_id.clone(),
                policy_version: 1,
                nonce: Uuid::from_u128(42),
                not_before: 0,
                expires_at: u64::MAX,
            },
            &key,
        )
        .unwrap();
        Seed {
            proof,
            signed,
            authority,
        }
    })
}

#[test]
fn both_transports_preserve_exact_proofs_full_u64_values_and_signed_context() {
    let s = seed();
    let proof = &s.proof;
    let legacy = serde_json::to_vec(proof).unwrap();
    let compact = proof.to_compact_json().unwrap();
    assert!(
        compact.len() * 2 < legacy.len(),
        "compact={} legacy={}",
        compact.len(),
        legacy.len()
    );
    for bytes in [&legacy, &compact] {
        let decoded = RefundProof::from_json(bytes).unwrap();
        assert_eq!(decoded.transition, proof.transition);
        assert_eq!(decoded.proof.proof_bytes, proof.proof.proof_bytes);
        assert_eq!(decoded.proof.public_inputs.sequence_number, u64::MAX);
        assert_eq!(decoded.to_compact_json().unwrap(), compact);
        decoded
            .verify_disclosed(
                &s.signed,
                &s.authority,
                100,
                &proof.transition.before.commitment().unwrap(),
            )
            .unwrap();
    }
    for bytes in [
        serde_json::to_vec(&proof.proof).unwrap(),
        proof.proof.to_compact_json().unwrap(),
    ] {
        let decoded = CommerceProof::from_json(&bytes).unwrap();
        assert_eq!(decoded.proof_bytes, proof.proof.proof_bytes);
        assert!(
            s.signed
                .terms
                .approval
                .verify_disclosed(&decoded)
                .unwrap()
                .valid
        );
    }
}

#[test]
fn decoding_never_substitutes_for_cryptographic_and_accounting_verification() {
    let s = seed();
    let compact = s.proof.to_compact_json().unwrap();
    let original: Value = serde_json::from_slice(&compact).unwrap();
    for mutate in 0..3 {
        let mut value = original.clone();
        match mutate {
            0 => {
                let mut bytes = s.proof.proof.proof_bytes.clone();
                bytes[3] = 3;
                value["proof"]["proofBytesBase64"] = json!(STANDARD.encode(bytes));
            }
            1 => value["proof"]["publicInputs"]["sequenceNumber"] = json!("1"),
            _ => value["transition"]["amount"] = json!("1"),
        }
        let decoded = RefundProof::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(decoded
            .verify_disclosed(
                &s.signed,
                &s.authority,
                100,
                &s.proof.transition.before.commitment().unwrap()
            )
            .is_err());
    }
}

#[test]
fn reject_unknown_formats_versions_fields_duplicates_and_noncanonical_base64() {
    let s = seed();
    let bytes = s.proof.proof.to_compact_json().unwrap();
    assert!(matches!(
        RefundProof::from_json(&bytes),
        Err(TransportError::UnsupportedFormat)
    ));
    assert!(matches!(
        CommerceProof::from_json(&s.proof.to_compact_json().unwrap()),
        Err(TransportError::UnsupportedFormat)
    ));
    let original: Value = serde_json::from_slice(&bytes).unwrap();
    for (field, value) in [
        ("format", json!("unknown")),
        ("version", json!(2)),
        ("version", json!(null)),
        ("extra", json!(true)),
    ] {
        let mut doc = original.clone();
        doc[field] = value;
        assert!(CommerceProof::from_json(&serde_json::to_vec(&doc).unwrap()).is_err());
    }
    for encoded in ["Zg", "Zg===", "Z g==", "Zg==\n", "Zh==", "_w==", "////="] {
        let mut doc = original.clone();
        doc["proof"]["proofBytesBase64"] = json!(encoded);
        assert!(
            CommerceProof::from_json(&serde_json::to_vec(&doc).unwrap()).is_err(),
            "{encoded}"
        );
    }
    let text = String::from_utf8(bytes).unwrap();
    for (from, to) in [
        ("\"version\":1", "\"version\":1,\"version\":1"),
        (
            "\"proofBytesBase64\":",
            "\"proofBytesBase64\":\"AA==\",\"proofBytesBase64\":",
        ),
    ] {
        assert!(CommerceProof::from_json(text.replacen(from, to, 1).as_bytes()).is_err());
    }
    let mut trailing = text.into_bytes();
    trailing.extend_from_slice(b"{}");
    assert!(CommerceProof::from_json(&trailing).is_err());
}

#[test]
fn enforce_encoded_and_decoded_limits_at_the_boundary() {
    assert!(matches!(
        CommerceProof::from_json(&vec![b' '; MAX_PROOF_JSON_BYTES + 1]),
        Err(TransportError::TooLarge)
    ));
    let mut doc: Value =
        serde_json::from_slice(&seed().proof.proof.to_compact_json().unwrap()).unwrap();
    let mut padded = serde_json::to_vec(&doc).unwrap();
    padded.resize(MAX_COMPACT_JSON_BYTES + 1, b' ');
    assert!(matches!(
        CommerceProof::from_json(&padded),
        Err(TransportError::TooLarge)
    ));
    let mut proof = seed().proof.proof.clone();
    proof.proof_bytes = vec![0; MAX_PROOF_SIZE];
    assert_eq!(
        CommerceProof::from_json(&proof.to_compact_json().unwrap())
            .unwrap()
            .proof_bytes
            .len(),
        MAX_PROOF_SIZE
    );
    for extra in [1, 2, 3] {
        proof.proof_bytes = vec![0; MAX_PROOF_SIZE + extra];
        assert!(matches!(
            proof.to_compact_json(),
            Err(TransportError::TooLarge)
        ));
        doc["proof"]["proofBytesBase64"] = json!(STANDARD.encode(&proof.proof_bytes));
        assert!(CommerceProof::from_json(&serde_json::to_vec(&doc).unwrap()).is_err());
        assert!(matches!(
            CommerceProof::from_json(&serde_json::to_vec(&proof).unwrap()),
            Err(TransportError::TooLarge)
        ));
    }
}

#[test]
fn encoding_vector_matches_javascript_but_is_not_a_verified_proof() {
    let bytes = include_bytes!("fixtures/compact-transport.json");
    let decoded = CommerceProof::from_json(bytes).unwrap();
    assert_eq!(decoded.proof_bytes, (0..=255u8).collect::<Vec<_>>());
    assert_eq!(decoded.public_inputs.sequence_number, 9007199254740993);
    assert_eq!(
        decoded.public_inputs.policy_params.get_cap(),
        Some(u64::MAX)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&decoded.to_compact_json().unwrap()).unwrap(),
        serde_json::from_slice::<Value>(bytes).unwrap()
    );
}
