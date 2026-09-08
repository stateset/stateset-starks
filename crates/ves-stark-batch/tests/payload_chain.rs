use std::sync::OnceLock;
use uuid::Uuid;
use ves_stark_air::Policy;
use ves_stark_batch::{
    verify_payload_bound_chain, BatchChainCheckpoint, BatchError, BatchMetadata, BatchPolicyKind,
    BatchProver, BatchPublicInputs, BatchStateRoot, BatchWitnessBuilder, PayloadBatch,
    PayloadChainLimits,
};
use ves_stark_primitives::{
    compute_policy_hash, field::GOLDILOCKS_PRIME, hash_to_felts,
    payload_amount::amount_witness_commitment, payload_v2::payload_plain_hash_v2,
    privacy::ProofPrivacy, public_inputs::PolicyParams, CompliancePublicInputs, FELT_ONE,
};
use ves_stark_prover::{ComplianceProver, ComplianceWitness};

struct Batch {
    bytes: Vec<u8>,
    inputs: BatchPublicInputs,
    events: Vec<CompliancePublicInputs>,
    proofs: Vec<Vec<u8>>,
}
impl Batch {
    fn borrowed(&self) -> PayloadBatch<'_> {
        PayloadBatch {
            proof_bytes: &self.bytes,
            public_inputs: &self.inputs,
            expected_events: &self.events,
            event_proofs: &self.proofs,
        }
    }
}
struct Chain {
    checkpoint: BatchChainCheckpoint,
    batches: Vec<Batch>,
}
fn id(tag: u8) -> Uuid {
    Uuid::from_bytes(std::array::from_fn(|i| tag + (i as u8) * 7))
}
fn chain() -> &'static Chain {
    static CHAIN: OnceLock<Chain> = OnceLock::new();
    CHAIN.get_or_init(|| build_chain(100, 2))
}
fn build_chain(first_sequence: u64, batch_count: u64) -> Chain {
    let tenant = id(1);
    let store = id(2);
    let mut root = BatchStateRoot::genesis();
    let checkpoint = BatchChainCheckpoint {
        state_root: root.root,
        tenant_id: tenant,
        store_id: store,
        next_sequence: Some(first_sequence),
        policy_kind: BatchPolicyKind::OrderTotalCap,
        policy_limit: 1000,
    };
    let params = PolicyParams::cap(1000);
    let policy_hash = compute_policy_hash("order_total.cap", &params).unwrap();
    let mut batches = Vec::new();
    for batch in 0..batch_count {
        let start = first_sequence + batch * 2;
        let metadata = BatchMetadata::new(
            id(10 + batch as u8),
            tenant,
            store,
            start,
            start + 1,
            1000 + batch,
        );
        let mut builder = BatchWitnessBuilder::new()
            .metadata(metadata.clone())
            .prev_state_root(root)
            .policy_limit(1000)
            .policy_hash(hash_to_felts(&policy_hash));
        let mut events = Vec::new();
        let mut proofs = Vec::new();
        for offset in 0..2 {
            let seq = start + offset;
            let amount = 100 + batch * 2 + offset;
            let inputs: CompliancePublicInputs = serde_json::from_value(serde_json::json!({
                    "eventId":id(20+(batch * 2 + offset) as u8),"tenantId":tenant,"storeId":store,
                    "sequenceNumber":seq,"payloadKind":2,
                    "payloadPlainHash":payload_plain_hash_v2(&amount_witness_commitment(amount),&[0x11;32]).to_hex(),
                    "payloadCipherHash":"0".repeat(64),"eventSigningHash":"0".repeat(64),
                    "policyId":"order_total.cap","policyParams":params,"policyHash":policy_hash.to_hex(),
                    "restHash":"11".repeat(32)
                })).unwrap();
            let witness = ComplianceWitness::try_new(amount, inputs).unwrap();
            let proof = ComplianceProver::with_policy(Policy::order_total_cap(1000))
                .prove(&witness)
                .unwrap();
            builder = builder
                .add_event(amount, witness.public_inputs.clone())
                .unwrap();
            events.push(witness.public_inputs.clone());
            proofs.push(proof.proof_bytes);
        }
        let witness = builder.build().unwrap();
        let proof = BatchProver::new().prove(&witness).unwrap();
        let next_root = witness.compute_new_state_root().unwrap();
        let inputs = BatchPublicInputs::try_new(
            root.root,
            next_root.root,
            witness.batch_id_felts(),
            witness.tenant_id_felts(),
            witness.store_id_felts(),
            start,
            start + 1,
            metadata.timestamp,
            2,
            true,
            BatchPolicyKind::OrderTotalCap,
            1000,
            witness.public_inputs_accumulator().unwrap(),
        )
        .unwrap();
        batches.push(Batch {
            bytes: proof.proof_bytes,
            inputs,
            events,
            proofs,
        });
        root = next_root;
    }
    Chain {
        checkpoint,
        batches,
    }
}
fn verify(
    checkpoint: &BatchChainCheckpoint,
    batches: &[PayloadBatch<'_>],
) -> Result<ves_stark_batch::VerifiedPayloadChain, BatchError> {
    verify_payload_bound_chain(
        checkpoint,
        batches,
        PayloadChainLimits::default(),
        ProofPrivacy::AllowDisclosure,
    )
}

#[test]
fn full_and_incremental_verification_produce_the_same_trusted_successor() {
    let c = chain();
    let all: Vec<_> = c.batches.iter().map(Batch::borrowed).collect();
    let verified = verify(&c.checkpoint, &all).unwrap();
    assert_eq!(verified.event_count(), 4);
    assert_eq!(verified.batches().len(), 2);
    assert!(verified
        .batches()
        .iter()
        .all(|b| b.details().valid && b.details().payload_binding_verified));
    assert_eq!(verified.checkpoint().next_sequence, Some(104));
    assert_eq!(
        verified.checkpoint().state_root,
        c.batches[1].inputs.new_state_root
    );
    let first = verify(&c.checkpoint, &all[..1]).unwrap();
    let second = verify(first.checkpoint(), &all[1..]).unwrap();
    assert_eq!(second.checkpoint(), verified.checkpoint());
    // Replayed proof bytes cannot advance the already advanced checkpoint.
    assert!(verify(verified.checkpoint(), &all).is_err());
    assert!(verify_payload_bound_chain(
        &c.checkpoint,
        &all,
        PayloadChainLimits::default(),
        ProofPrivacy::Confidential
    )
    .is_err());
}

#[test]
fn checkpoint_pins_root_scope_sequence_and_policy_before_proof_work() {
    let c = chain();
    // An empty aggregate would fail parsing; mismatches must instead fail preflight.
    let batch = PayloadBatch {
        proof_bytes: &[],
        ..c.batches[0].borrowed()
    };
    for case in 0..7 {
        let mut checkpoint = c.checkpoint.clone();
        match case {
            0 => checkpoint.state_root[0] += FELT_ONE,
            1 => checkpoint.tenant_id = id(5),
            2 => checkpoint.store_id = id(6),
            3 => checkpoint.next_sequence = Some(99),
            4 => checkpoint.policy_kind = BatchPolicyKind::AmlThreshold,
            5 => checkpoint.policy_limit = 999,
            _ => checkpoint.next_sequence = None,
        }
        assert!(matches!(
            verify(&checkpoint, &[batch]),
            Err(BatchError::InvalidPublicInputs(_) | BatchError::InvalidStateChain { .. })
        ));
    }
    let mut checkpoint = c.checkpoint.clone();
    checkpoint.next_sequence = Some(GOLDILOCKS_PRIME);
    assert!(matches!(
        verify(&checkpoint, &[batch]),
        Err(BatchError::InvalidPublicInputs(_))
    ));
    checkpoint = c.checkpoint.clone();
    checkpoint.policy_limit = GOLDILOCKS_PRIME;
    assert!(matches!(
        verify(&checkpoint, &[batch]),
        Err(BatchError::InvalidPublicInputs(_))
    ));
    assert!(matches!(
        verify(&c.checkpoint, &[]),
        Err(BatchError::EmptyBatch)
    ));
}

#[test]
fn whole_chain_admission_rejects_gaps_duplicates_and_later_budget_excess() {
    let c = chain();
    let first = c.batches[0].borrowed();
    let second = c.batches[1].borrowed();
    let bytes = first.proof_bytes.len()
        + second.proof_bytes.len()
        + first
            .event_proofs
            .iter()
            .chain(second.event_proofs)
            .map(Vec::len)
            .sum::<usize>();
    for limits in [
        PayloadChainLimits {
            max_batches: 1,
            ..Default::default()
        },
        PayloadChainLimits {
            max_events: 3,
            ..Default::default()
        },
        PayloadChainLimits {
            max_proof_bytes: bytes - 1,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            verify_payload_bound_chain(
                &c.checkpoint,
                &[first, second],
                limits,
                ProofPrivacy::AllowDisclosure
            ),
            Err(BatchError::InvalidPublicInputs(_))
        ));
    }
    // Corrupt the first aggregate to establish that later metadata is checked first.
    let first = PayloadBatch {
        proof_bytes: &[],
        ..first
    };
    let mut changed = second.public_inputs.clone();
    changed.sequence_start += FELT_ONE;
    changed.sequence_end += FELT_ONE;
    assert!(matches!(
        verify(
            &c.checkpoint,
            &[
                first,
                PayloadBatch {
                    public_inputs: &changed,
                    ..second
                }
            ]
        ),
        Err(BatchError::InvalidPublicInputs(_))
    ));
    changed = second.public_inputs.clone();
    changed.prev_state_root[0] += FELT_ONE;
    assert!(matches!(
        verify(
            &c.checkpoint,
            &[
                first,
                PayloadBatch {
                    public_inputs: &changed,
                    ..second
                }
            ]
        ),
        Err(BatchError::InvalidStateChain { batch_index: 1, .. })
    ));
    changed = second.public_inputs.clone();
    changed.batch_id = first.public_inputs.batch_id;
    assert!(matches!(
        verify(
            &c.checkpoint,
            &[
                first,
                PayloadBatch {
                    public_inputs: &changed,
                    ..second
                }
            ]
        ),
        Err(BatchError::InvalidPublicInputs(_))
    ));
    let mut events = second.expected_events.to_vec();
    events[0].event_id = first.expected_events[0].event_id;
    assert!(matches!(
        verify(
            &c.checkpoint,
            &[
                first,
                PayloadBatch {
                    expected_events: &events,
                    ..second
                }
            ]
        ),
        Err(BatchError::InvalidPublicInputs(_))
    ));
}

#[test]
fn a_late_invalid_event_proof_never_returns_a_partial_checkpoint() {
    let c = chain();
    let before = c.checkpoint.clone();
    let mut proofs = c.batches[1].proofs.clone();
    proofs[1][3] = 3;
    let second = PayloadBatch {
        event_proofs: &proofs,
        ..c.batches[1].borrowed()
    };
    assert!(matches!(
        verify(&c.checkpoint, &[c.batches[0].borrowed(), second]),
        Err(BatchError::VerificationFailed { batch_index: 1, .. })
    ));
    assert_eq!(c.checkpoint, before);
}

#[test]
fn terminal_sequence_produces_an_exhausted_checkpoint_without_wrapping() {
    let c = build_chain(GOLDILOCKS_PRIME - 2, 1);
    let verified = verify(&c.checkpoint, &[c.batches[0].borrowed()]).unwrap();
    assert_eq!(verified.checkpoint().next_sequence, None);
    assert_eq!(
        verified.checkpoint().state_root,
        c.batches[0].inputs.new_state_root
    );
    assert!(verify(verified.checkpoint(), &[chain().batches[0].borrowed()]).is_err());
}

#[test]
fn all_event_proof_sizes_are_checked_before_individual_verification() {
    let c = chain();
    let b = &c.batches[0];
    let mut proofs = b.proofs.clone();
    proofs[0].clear();
    proofs[1] = vec![0; ves_stark_verifier::MAX_PROOF_SIZE + 1];
    assert!(matches!(
        ves_stark_batch::verify_payload_bound_batch(
            &b.bytes,
            &b.inputs,
            &b.events,
            &proofs,
            ProofPrivacy::AllowDisclosure
        ),
        Err(BatchError::ProofTooLarge { .. })
    ));
}
