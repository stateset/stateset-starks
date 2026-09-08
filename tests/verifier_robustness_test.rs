#[path = "../fuzz/fuzz_targets/proof_seeds.rs"]
mod proof_seeds;
use ves_stark_air::Policy;
use ves_stark_verifier::verify_compliance_proof;

fn verify(bytes: &[u8], batch: bool) -> bool {
    let s = proof_seeds::seeds();
    if batch {
        ves_stark_batch::verify_batch_proof(bytes, &s.batch).is_ok_and(|r| r.valid)
    } else {
        verify_compliance_proof(
            bytes,
            &s.event,
            &Policy::order_total_cap(1000),
            &s.commitment,
        )
        .is_ok_and(|r| r.valid)
    }
}

#[test]
fn valid_proof_header_mutations_are_rejected_without_panicking() {
    let s = proof_seeds::seeds();
    for (bytes, batch) in [(&s.proof, false), (&s.batch_proof, true)] {
        assert!(verify(bytes, batch));
        for offset in 0..4 {
            for value in 0..=255u8 {
                if bytes[offset] == value {
                    continue;
                }
                let mut changed = bytes.clone();
                changed[offset] = value;
                assert!(
                    !verify(&changed, batch),
                    "accepted header offset {offset}, value {value}, batch={batch}"
                );
            }
        }
    }
}

#[test]
fn proof_boundaries_reject_truncation_and_trailing_data() {
    let s = proof_seeds::seeds();
    for (bytes, batch) in [(&s.proof, false), (&s.batch_proof, true)] {
        for suffix in [vec![0], b"ignored trailing data".to_vec(), bytes.clone()] {
            let mut changed = bytes.clone();
            changed.extend(suffix);
            assert!(!verify(&changed, batch));
        }
        for len in [0, 1, 3, 6, 32, bytes.len() / 2, bytes.len() - 1] {
            assert!(!verify(&bytes[..len], batch));
        }
    }
}

#[test]
fn estimator_hash_bound_matches_the_configured_hashers() {
    use winter_crypto::{hashers::Blake3_256, Hasher};
    assert_eq!(
        ves_stark_air::options::HASH_SECURITY_BITS,
        <Blake3_256<ves_stark_primitives::Felt> as Hasher>::COLLISION_RESISTANCE as usize
    );
}

#[test]
fn strict_builder_and_success_tokens_reject_invalid_diagnostics() {
    use ves_stark_verifier::ComplianceVerification;
    let s = proof_seeds::seeds();
    let token = ComplianceVerification::new(&s.proof, &s.event)
        .witness_only()
        .verify()
        .unwrap();
    assert!(token.details().valid);
    let mut wrong = s.event.clone();
    wrong.event_id = uuid::Uuid::from_u128(123);
    let builder = || ComplianceVerification::new(&s.proof, &wrong).witness_only();
    assert!(builder().run().is_err());
    assert!(!builder().diagnostic().run().unwrap().valid);
    assert!(builder().diagnostic().verify().is_err());
    let aggregate = ves_stark_batch::BatchVerifier::new()
        .verify_strict(&s.batch_proof, &s.batch)
        .unwrap();
    assert!(!aggregate.details().payload_binding_verified);
    let mut changed = s.batch.clone();
    changed.new_state_root[0] += ves_stark_primitives::FELT_ONE;
    assert!(ves_stark_batch::BatchVerifier::new()
        .verify_strict(&s.batch_proof, &changed)
        .is_err());
}
