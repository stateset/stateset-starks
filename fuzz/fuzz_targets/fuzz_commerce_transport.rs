//! Raw/seeded transport parsing and lossless re-encoding. These assertions cover
//! transport only: a decoded document is never treated as a verified proof.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ves_stark_commerce::{refund::RefundProof, CommerceProof};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 1024 * 1024 {
        return;
    }
    check(bytes);
    // A syntactically valid envelope lets even short fuzz inputs reach typed
    // fields and base64 decoding. Its byte pattern is NOT a valid STARK.
    let mut seed =
        include_bytes!("../../crates/ves-stark-commerce/tests/fixtures/compact-transport.json")
            .to_vec();
    for edit in bytes.chunks_exact(3).take(128) {
        let offset = u16::from_le_bytes([edit[0], edit[1]]) as usize % seed.len();
        seed[offset] = edit[2];
    }
    check(&seed);
});

fn check(bytes: &[u8]) {
    if let Ok(proof) = CommerceProof::from_json(bytes) {
        if let Ok(encoded) = proof.to_compact_json() {
            let decoded = CommerceProof::from_json(&encoded).unwrap();
            assert_eq!(decoded.proof_bytes, proof.proof_bytes);
            assert_eq!(
                serde_json::to_value(decoded.public_inputs).unwrap(),
                serde_json::to_value(proof.public_inputs).unwrap()
            );
        }
    }
    if let Ok(proof) = RefundProof::from_json(bytes) {
        if let Ok(encoded) = proof.to_compact_json() {
            let decoded = RefundProof::from_json(&encoded).unwrap();
            assert_eq!(decoded.transition, proof.transition);
            assert_eq!(decoded.proof.proof_bytes, proof.proof.proof_bytes);
            assert_eq!(
                serde_json::to_value(decoded.proof.public_inputs).unwrap(),
                serde_json::to_value(proof.proof.public_inputs).unwrap()
            );
        }
    }
}
