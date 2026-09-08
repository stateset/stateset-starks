use uuid::Uuid;
use ves_stark_batch::{
    BatchMetadata, BatchPolicyKind, BatchProver, BatchPublicInputs, BatchWitnessBuilder,
};
use ves_stark_primitives::{
    compute_policy_hash, field::GOLDILOCKS_PRIME, hash_to_felts, public_inputs::PolicyParams,
    CompliancePublicInputs, FELT_ZERO,
};

#[test]
fn checked_inputs_reject_modular_aliases_and_accept_the_largest_field_integer() {
    let make = |start, end, time, limit| {
        BatchPublicInputs::try_new(
            [FELT_ZERO; 4],
            [FELT_ZERO; 4],
            [FELT_ZERO; 4],
            [FELT_ZERO; 4],
            [FELT_ZERO; 4],
            start,
            end,
            time,
            1,
            true,
            BatchPolicyKind::OrderTotalCap,
            limit,
            [FELT_ZERO; 8],
        )
    };
    let max = GOLDILOCKS_PRIME - 1;
    let inputs = make(max, max, max, max).unwrap();
    assert_eq!(inputs.sequence_start.as_int(), max);
    assert_eq!(inputs.timestamp.as_int(), max);
    assert_eq!(inputs.policy_limit_u64(), max);
    for value in [GOLDILOCKS_PRIME, GOLDILOCKS_PRIME + 1, u64::MAX] {
        assert!(make(value, value, 1, 1000).is_err());
        assert!(make(1, value, 1, 1000).is_err());
        assert!(make(1, 1, value, 1000).is_err());
        assert!(make(1, 1, 1, value).is_err());
    }
    assert!(make(2, 1, 1, 1000).is_err());
    assert!(make(1, 2, 1, 1000).is_err());
}

#[test]
fn raw_witness_and_root_generation_reject_wrapping_before_proving() {
    let params = PolicyParams::cap(1000);
    let hash = compute_policy_hash("order_total.cap", &params).unwrap();
    let tenant = Uuid::new_v4();
    let store = Uuid::new_v4();
    let inputs:CompliancePublicInputs=serde_json::from_value(serde_json::json!({
        "eventId":Uuid::new_v4(),"tenantId":tenant,"storeId":store,"sequenceNumber":1,"payloadKind":1,
        "payloadPlainHash":"11".repeat(32),"payloadCipherHash":"22".repeat(32),"eventSigningHash":"33".repeat(32),
        "policyId":"order_total.cap","policyParams":params,"policyHash":hash.to_hex()
    })).unwrap();
    let witness = BatchWitnessBuilder::new()
        .metadata(BatchMetadata::new(Uuid::new_v4(), tenant, store, 1, 1, 100))
        .policy_limit(1000)
        .policy_hash(hash_to_felts(&hash))
        .add_event(100, inputs)
        .unwrap()
        .build()
        .unwrap();
    for case in 0..4 {
        let mut bad = witness.clone();
        match case {
            0 => bad.metadata.timestamp = GOLDILOCKS_PRIME + 100,
            1 => bad.policy_limit = GOLDILOCKS_PRIME + 1000,
            2 => bad.metadata.sequence_start = GOLDILOCKS_PRIME + 1,
            _ => bad.metadata.sequence_end = u64::MAX,
        }
        assert!(bad
            .validate()
            .unwrap_err()
            .to_string()
            .contains("modular reduction"));
        assert!(bad.compute_new_state_root().is_err());
        assert!(BatchProver::new()
            .prove(&bad)
            .unwrap_err()
            .to_string()
            .contains("modular reduction"));
    }
    let mut noncanonical = witness.clone();
    noncanonical.policy_hash[0] += ves_stark_primitives::felt_from_u64(1u64 << 32);
    assert!(noncanonical
        .validate()
        .unwrap_err()
        .to_string()
        .contains("canonical u32"));
    assert!(BatchProver::new()
        .prove(&noncanonical)
        .unwrap_err()
        .to_string()
        .contains("canonical u32"));
}

#[test]
fn checked_inputs_reject_non_uuid_field_limbs() {
    let bad = [ves_stark_primitives::felt_from_u64(u32::MAX as u64 + 1); 4];
    for index in 0..3 {
        let mut ids = [[FELT_ZERO; 4]; 3];
        ids[index] = bad;
        assert!(BatchPublicInputs::try_new(
            [FELT_ZERO; 4],
            [FELT_ZERO; 4],
            ids[0],
            ids[1],
            ids[2],
            1,
            1,
            100,
            1,
            true,
            BatchPolicyKind::OrderTotalCap,
            1000,
            [FELT_ZERO; 8]
        )
        .is_err());
    }
}
