# Trusted checkpoints for payload-bound batch chains

`verify_payload_bound_chain` verifies a nonempty batch sequence against an
independently trusted `BatchChainCheckpoint`. Success requires every aggregate
STARK and every independently authenticated V2 event proof. The checkpoint pins
one tenant, store, next sequence, predecessor state root, policy kind and limit.
A submitted first batch cannot choose its own starting root or weaker policy.

```rust
use ves_stark_batch::{
    verify_payload_bound_chain, BatchChainCheckpoint, PayloadBatch,
    PayloadChainLimits, VerifiedPayloadChain,
};
use ves_stark_primitives::privacy::ProofPrivacy;

fn verify_submission(
    trusted: &BatchChainCheckpoint,
    submission: &[PayloadBatch<'_>],
) -> Result<VerifiedPayloadChain, ves_stark_batch::BatchError> {
    verify_payload_bound_chain(
        trusted, submission, PayloadChainLimits::default(),
        ProofPrivacy::AllowDisclosure,
    )
}
```

Each `PayloadBatch` borrows aggregate proof bytes, batch public inputs, the ordered
expected events, and their individual proof bytes. Authenticate expected events
independently of the submitting prover. The checkpoint checks scope and sequence;
it does not authenticate arbitrary payload commitments supplied in the same bundle.

The verifier preflights the entire submission before evaluating any STARK:

- Nonempty batches and matching event/proof counts.
- Total batch, event and proof-byte budgets, with checked arithmetic.
- Scope, fixed policy, compliance, consecutive sequences and state-root links.
- Unique batch and event IDs within the submitted chain.

Default admission limits are 64 batches, 1,024 events, and 64 MiB of total aggregate
plus individual proof bytes. Each proof also obeys its existing verifier byte
limit. `PayloadChainLimits` allows an application to choose tighter budgets.
Enforce transport limits before reading/buffering request bodies; this API accepts
already allocated slices. No proof compression or zero-knowledge construction is
introduced.

After preflight, each batch must pass ordered-event accumulation, Merkle/final
state-root reconstruction, aggregate verification, and all V2 event proofs. Cheap
context/root checks and aggregate verification precede individual proof evaluation.
`VerifiedPayloadChain` exposes immutable per-batch results, event count and the
successor checkpoint. Failure at any position returns no partial result and never
mutates the caller's checkpoint.

## Persisting the successor

After verification, compare-and-swap the stored checkpoint from the trusted
predecessor to `verified.checkpoint()` in the same transaction that records event
consumption. If another worker advanced it, reject or revalidate the submission
against the new state. Merely receiving a successful verification result does not
consume an event or persist a checkpoint.

A root/sequence checkpoint does not store every historical event ID. To reject a
freshly proved reuse of an old ID at a new sequence across separate calls, retain a
persistent uniqueness registry. Within one call the verifier rejects duplicate
batch/event IDs. Timestamp freshness, clock policy, source authenticity and
explicit policy rotation remain application responsibilities. Authorize policy
changes independently; never derive a replacement checkpoint from the proof alone.

`BatchVerifier::verify_chain` remains the legacy aggregate-only API: it checks
internal chain links but does not establish a trusted first root, fixed policy,
or independent V2 payload binding. Use the new API when those guarantees matter.

## Batch integer boundaries

The current batch AIR stores sequence numbers, timestamp and policy limit in one
Goldilocks field element each. Application integers must therefore be in
`0..18446744069414584321` (exclusive upper bound). This is narrower than u64;
amounts still use full-width u64 limbs and the per-event proof encoding is unchanged.

`BatchPublicInputs::try_new` checks integer bounds, u32 UUID limbs and input
consistency before conversion. The batch prover, CLI and C binding use the checked
constructor. Witness validation rejects out-of-range metadata before hashing or
trace allocation and rejects noncanonical policy-hash limbs. Witness state-root
computation also rejects out-of-range metadata instead of returning a wrapped hash.

The legacy `BatchPublicInputs::new` remains a field-level constructor with modular
conversion for compatibility with direct AIR callers. Use `try_new` for application
integers. Serialized proof readers already reject noncanonical field encodings.
Previously generated canonical proofs and batch serialization versions are unchanged.

When a verified batch ends at `18446744069414584320`, its successor checkpoint has
`next_sequence: None`. That means the current sequence space is exhausted. The
verifier rejects further batches instead of wrapping to zero; expansion requires
a separately versioned AIR/protocol change.
