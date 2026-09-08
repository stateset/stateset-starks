//! Payload-bound chain verification rooted in an independently trusted checkpoint.
use super::{verify_payload_bound_batch, VerifiedPayloadBatch, MAX_BATCH_PROOF_SIZE};
use crate::{BatchError, BatchMetadata, BatchPolicyKind, BatchPublicInputs};
use std::collections::HashSet;
use uuid::Uuid;
use ves_stark_primitives::{
    field::GOLDILOCKS_PRIME, privacy::ProofPrivacy, CompliancePublicInputs, Felt,
};

/// Trusted starting position for one tenant/store and one fixed policy.
///
/// Obtain this from trusted storage, never from the untrusted proof bundle.
/// Policy changes require an explicitly authorized new checkpoint. Persist a
/// verified successor with compare-and-swap against this predecessor so concurrent
/// submissions cannot independently advance the same local checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchChainCheckpoint {
    /// Expected predecessor state root.
    pub state_root: [Felt; 4],
    /// Tenant whose event stream is being verified.
    pub tenant_id: Uuid,
    /// Store whose event stream is being verified.
    pub store_id: Uuid,
    /// Expected next sequence. None means the current field-sized sequence space
    /// is exhausted; no subsequent batch is accepted for that checkpoint.
    pub next_sequence: Option<u64>,
    /// Authorized policy kind, fixed across this chain.
    pub policy_kind: BatchPolicyKind,
    /// Authorized policy limit, fixed across this chain.
    pub policy_limit: u64,
}

/// Borrowed aggregate proof, public inputs, and independently authenticated V2
/// event expectations. All independent proofs must correspond positionally to
/// those expectations. This structure is input data, not a verification result.
#[derive(Clone, Copy)]
pub struct PayloadBatch<'a> {
    /// Untrusted aggregate proof bytes.
    pub proof_bytes: &'a [u8],
    /// Claimed batch inputs, constrained by the trusted checkpoint and events.
    pub public_inputs: &'a BatchPublicInputs,
    /// Ordered event inputs authenticated independently of the proof submission.
    pub expected_events: &'a [CompliancePublicInputs],
    /// Untrusted individual proofs in the same order as the expected events.
    pub event_proofs: &'a [Vec<u8>],
}

/// Caller-controlled admission budget checked over the entire chain before any
/// STARK verification. Counts and byte sums use checked arithmetic. Transport
/// limits must additionally be enforced before buffering network input.
#[derive(Debug, Clone, Copy)]
pub struct PayloadChainLimits {
    /// Maximum number of batches per call.
    pub max_batches: usize,
    /// Maximum total number of events per call.
    pub max_events: usize,
    /// Maximum aggregate plus individual proof bytes per call.
    pub max_proof_bytes: usize,
}
impl Default for PayloadChainLimits {
    fn default() -> Self {
        Self {
            max_batches: 64,
            max_events: 1024,
            max_proof_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Complete, immutable success: every aggregate, payload proof, root link, scope,
/// sequence and policy check passed. No partially verified checkpoint is returned.
#[derive(Debug, Clone)]
#[must_use]
pub struct VerifiedPayloadChain {
    checkpoint: BatchChainCheckpoint,
    batches: Vec<VerifiedPayloadBatch>,
    event_count: usize,
}
impl VerifiedPayloadChain {
    /// Successor checkpoint to persist atomically against the trusted predecessor.
    pub fn checkpoint(&self) -> &BatchChainCheckpoint {
        &self.checkpoint
    }
    /// Verified per-batch details, in order.
    pub fn batches(&self) -> &[VerifiedPayloadBatch] {
        &self.batches
    }
    /// Total number of authenticated events in this call.
    pub fn event_count(&self) -> usize {
        self.event_count
    }
}

fn invalid(message: impl Into<String>) -> BatchError {
    BatchError::InvalidPublicInputs(message.into())
}

/// Verify a nonempty chain of aggregate AND payload-bound event proofs from a
/// trusted checkpoint. Cheap whole-chain validation and admission checks precede
/// cryptographic work. A failure returns no successor and mutates no caller state.
///
/// Duplicate batch/event IDs are rejected within this call. Cross-call ID reuse
/// requires the application's persistent event registry; a root/sequence
/// checkpoint alone does not retain the set of IDs used in all prior batches.
/// Timestamps are authenticated by the proof but clock/freshness policy remains
/// the application's responsibility. This is composition, not proof compression.
pub fn verify_payload_bound_chain(
    checkpoint: &BatchChainCheckpoint,
    batches: &[PayloadBatch<'_>],
    limits: PayloadChainLimits,
    privacy: ProofPrivacy,
) -> Result<VerifiedPayloadChain, BatchError> {
    privacy.enforce().map_err(|e| invalid(e.to_string()))?;
    if batches.is_empty() {
        return Err(BatchError::EmptyBatch);
    }
    if batches.len() > limits.max_batches {
        return Err(invalid("chain exceeds batch count limit"));
    }
    if checkpoint.policy_limit >= GOLDILOCKS_PRIME
        || checkpoint
            .next_sequence
            .is_some_and(|s| s >= GOLDILOCKS_PRIME)
    {
        return Err(invalid("checkpoint integer exceeds the batch field range"));
    }
    if checkpoint.tenant_id.is_nil() || checkpoint.store_id.is_nil() {
        return Err(invalid("checkpoint tenant and store must be non-nil"));
    }
    let mut event_count = 0usize;
    let mut proof_bytes = 0usize;
    // First pass bounds subsequent allocations/work, including later batches.
    for batch in batches {
        let count = batch.public_inputs.validate()?;
        if count == 0 || batch.expected_events.len() != count || batch.event_proofs.len() != count {
            return Err(invalid(
                "chain requires one V2 proof per event in each nonempty batch",
            ));
        }
        event_count = event_count
            .checked_add(count)
            .ok_or_else(|| invalid("chain event count overflow"))?;
        if event_count > limits.max_events {
            return Err(invalid("chain exceeds event count limit"));
        }
        for (bytes, limit) in std::iter::once((batch.proof_bytes, MAX_BATCH_PROOF_SIZE)).chain(
            batch
                .event_proofs
                .iter()
                .map(|p| (p.as_slice(), ves_stark_verifier::MAX_PROOF_SIZE)),
        ) {
            if bytes.len() > limit {
                return Err(BatchError::ProofTooLarge {
                    size: bytes.len(),
                    max_size: limit,
                });
            }
            proof_bytes = proof_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| invalid("chain proof size overflow"))?;
            if proof_bytes > limits.max_proof_bytes {
                return Err(invalid("chain exceeds total proof byte limit"));
            }
        }
    }
    let tenant = BatchMetadata::uuid_to_felts(&checkpoint.tenant_id);
    let store = BatchMetadata::uuid_to_felts(&checkpoint.store_id);
    let mut next = checkpoint.clone();
    let mut event_ids = HashSet::with_capacity(event_count);
    let mut batch_ids = HashSet::with_capacity(batches.len());
    for (index, batch) in batches.iter().enumerate() {
        let inputs = batch.public_inputs;
        if inputs.tenant_id != tenant || inputs.store_id != store {
            return Err(invalid(format!("chain scope mismatch at batch {index}")));
        }
        if inputs.policy_kind_enum() != Some(checkpoint.policy_kind)
            || inputs.policy_limit_u64() != checkpoint.policy_limit
            || !inputs.is_all_compliant()
        {
            return Err(invalid(format!(
                "chain policy or compliance mismatch at batch {index}"
            )));
        }
        if Some(inputs.sequence_start.as_int()) != next.next_sequence {
            return Err(invalid(format!(
                "chain sequence mismatch or exhausted checkpoint at batch {index}"
            )));
        }
        if inputs.prev_state_root != next.state_root {
            return Err(BatchError::InvalidStateChain {
                batch_index: index,
                expected: next.state_root.map(|f| f.as_int()),
                actual: inputs.prev_state_root.map(|f| f.as_int()),
            });
        }
        if !batch_ids.insert(inputs.batch_id.map(|f| f.as_int())) {
            return Err(invalid(format!("duplicate batch ID at batch {index}")));
        }
        for (event_index, event) in batch.expected_events.iter().enumerate() {
            if event.payload_kind != 2
                || event.tenant_id != checkpoint.tenant_id
                || event.store_id != checkpoint.store_id
                || event.sequence_number != inputs.sequence_start.as_int() + event_index as u64
            {
                return Err(invalid(format!(
                    "chain event context mismatch at batch {index}"
                )));
            }
            if !event_ids.insert(event.event_id) {
                return Err(invalid("duplicate event ID in chain"));
            }
        }
        next.state_root = inputs.new_state_root;
        next.next_sequence = inputs
            .sequence_end
            .as_int()
            .checked_add(1)
            .filter(|s| *s < GOLDILOCKS_PRIME);
    }
    let mut verified = Vec::with_capacity(batches.len());
    for (index, batch) in batches.iter().enumerate() {
        let result = verify_payload_bound_batch(
            batch.proof_bytes,
            batch.public_inputs,
            batch.expected_events,
            batch.event_proofs,
            privacy,
        )
        .map_err(|e| BatchError::VerificationFailed {
            batch_index: index,
            message: e.to_string(),
        })?;
        verified.push(result);
    }
    Ok(VerifiedPayloadChain {
        checkpoint: next,
        batches: verified,
        event_count,
    })
}
