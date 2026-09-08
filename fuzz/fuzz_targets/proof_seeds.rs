//! Fixed synthetic valid proofs for regression tests and structure-aware fuzzing.
use std::sync::OnceLock;
use ves_stark_air::Policy;
use ves_stark_batch::{
    BatchMetadata, BatchPolicyKind, BatchProver, BatchPublicInputs, BatchWitnessBuilder,
};
use ves_stark_primitives::{
    hash_to_felts,
    public_inputs::{compute_policy_hash, CompliancePublicInputs, PolicyParams},
};
use ves_stark_prover::{ComplianceProver, ComplianceWitness};

pub struct Seeds {
    pub event: CompliancePublicInputs,
    pub commitment: [u64; 4],
    pub proof: Vec<u8>,
    pub batch: BatchPublicInputs,
    pub batch_proof: Vec<u8>,
}

pub fn seeds() -> &'static Seeds {
    static SEEDS: OnceLock<Seeds> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let params = PolicyParams::cap(1000);
        let policy_hash = compute_policy_hash("order_total.cap", &params).unwrap();
        let event = serde_json::from_value::<CompliancePublicInputs>(serde_json::json!({
            "eventId":"11111113-2222-4333-8444-555555555553",
            "tenantId":"11111111-2222-4333-8444-555555555551",
            "storeId":"11111112-2222-4333-8444-555555555552",
            "sequenceNumber":1,"payloadKind":1,"payloadPlainHash":"11".repeat(32),
            "payloadCipherHash":"22".repeat(32),"eventSigningHash":"33".repeat(32),
            "policyId":"order_total.cap","policyParams":params,"policyHash":policy_hash.to_hex()
        }))
        .unwrap();
        let witness = ComplianceWitness::try_new(100, event).unwrap();
        let single = ComplianceProver::with_policy(Policy::order_total_cap(1000))
            .prove(&witness)
            .unwrap();
        let metadata = BatchMetadata::new(
            witness.public_inputs.event_id,
            witness.public_inputs.tenant_id,
            witness.public_inputs.store_id,
            1,
            1,
            100,
        );
        let batch_witness = BatchWitnessBuilder::new()
            .metadata(metadata)
            .policy_limit(1000)
            .policy_hash(hash_to_felts(&policy_hash))
            .add_event(100, witness.public_inputs.clone())
            .unwrap()
            .build()
            .unwrap();
        let batch_proof = BatchProver::new().prove(&batch_witness).unwrap();
        let batch = BatchPublicInputs::new(
            batch_witness.prev_state_root.root,
            batch_witness.compute_new_state_root().unwrap().root,
            batch_witness.batch_id_felts(),
            batch_witness.tenant_id_felts(),
            batch_witness.store_id_felts(),
            1,
            1,
            100,
            1,
            true,
            BatchPolicyKind::OrderTotalCap,
            1000,
            batch_witness.public_inputs_accumulator().unwrap(),
        );
        Seeds {
            event: witness.public_inputs.clone(),
            commitment: single.witness_commitment,
            proof: single.proof_bytes,
            batch,
            batch_proof: batch_proof.proof_bytes,
        }
    })
}
