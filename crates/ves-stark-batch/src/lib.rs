//! VES STARK Batch Proofs
//!
//! **No confidentiality guarantee:** proof transcripts can disclose witness amounts.
//! Use only for disclosed computational integrity; zero-knowledge requirements fail closed
//! through the privacy-aware APIs. Legacy low-level APIs remain integrity-only.
//!
//! This crate provides batch state transition proofs for VES compliance.
//! It enables proving that N compliance events were all verified correctly
//! with a single STARK proof, along with state transition integrity.
//!
//! # Batch proofs production-hardening note
//!
//! Batch proofs are production-focused:
//! - They bind per-event policy consistency, sequence continuity, and witness commitments.
//! - They compute compliance/accumulator state inside the AIR and enforce Merkle and finalization hashing
//!   in-circuit.
//! - They expose a public ordered accumulator over canonical per-event public-input hashes so
//!   external verifiers can bind proofs to an expected event stream.
//!
//! Security note: batch proofs still do not embed payload-to-amount linkage inside this crate.
//! Use [`verify_payload_bound_chain`] with independently authenticated V2 event
//! expectations and a trusted checkpoint when verifying a payload-bound stream.
//! This retains each event proof and does not compress them into the aggregate AIR.
//!
//! # Architecture
//!
//! The batch proof system consists of:
//! - **State Model**: Rescue-based Merkle tree of compliance events
//! - **Batch AIR**: Extended constraints for multi-event verification
//! - **Batch Prover**: Generates proofs for event batches
//! - **Batch Verifier**: Verifies batch proofs
//!
//! # Usage
//!
//! ```ignore
//! use ves_stark_batch::{
//!     BatchProver, BatchProverConfig, BatchWitness, BatchWitnessBuilder,
//!     BatchEventWitness, BatchMetadata, BatchVerifier
//! };
//!
//! // Create batch metadata
//! let metadata = BatchMetadata::new(batch_id, tenant_id, store_id, 0, 9);
//!
//! // Build batch witness
//! let witness = BatchWitnessBuilder::new()
//!     .metadata(metadata)
//!     .policy_hash(policy_hash)
//!     .policy_limit(10000)
//!     .add_event(5000, public_inputs1)
//!     .add_event(3000, public_inputs2)
//!     .build()?;
//!
//! // Generate batch proof
//! let prover = BatchProver::new();
//! let proof = prover.prove(&witness)?;
//!
//! // Verify batch proof
//! let verifier = BatchVerifier::new();
//! let result = verifier.verify(&proof.proof_bytes, &public_inputs)?;
//! assert!(result.valid);
//! ```

// Crate-level lints.
//
// `forbid(unsafe_code)` is meaningful here rather than decorative: this crate
// contains no `unsafe`, and the only crate in the workspace that does
// (`ves-stark-zig`, the C FFI surface) is deliberately excluded. `forbid` — not
// `deny` — so it cannot be locally overridden by an `allow` attribute.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod air;
pub mod error;
pub(crate) mod json_num;
pub mod prover;
pub mod public_inputs;
pub mod serialization;
pub mod state;
pub mod verifier;

// Re-exports for convenience
pub use error::BatchError;
pub use public_inputs::{compute_public_inputs_accumulator, BatchPolicyKind, BatchPublicInputs};

// Prover types
pub use prover::{
    BatchEventWitness, BatchProof, BatchProofMetadata, BatchProver, BatchProverConfig,
    BatchTraceBuilder, BatchWitness, BatchWitnessBuilder,
};

// Verifier types
pub use verifier::{
    verify_batch_proof, verify_batch_with_event_proofs, verify_payload_bound_batch,
    verify_payload_bound_chain, BatchChainCheckpoint, BatchVerificationResult, BatchVerifier,
    PayloadBatch, PayloadChainLimits, VerifiedAggregate, VerifiedPayloadBatch,
    VerifiedPayloadChain,
};

// Serialization
pub use serialization::{SerializableBatchProof, SerializableBatchPublicInputs};

// State types
pub use state::{BatchMetadata, BatchStateRoot, EventLeaf, EventMerkleTree};
