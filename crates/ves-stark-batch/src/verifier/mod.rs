//! Batch verifier module
//!
//! This module provides verification for batch state transition proofs.

mod batch_verifier;
mod event_proofs;
mod payload_chain;
pub use event_proofs::{
    verify_batch_with_event_proofs, verify_payload_bound_batch, VerifiedPayloadBatch,
};
pub use payload_chain::{
    verify_payload_bound_chain, BatchChainCheckpoint, PayloadBatch, PayloadChainLimits,
    VerifiedPayloadChain,
};

pub use batch_verifier::{
    verify_batch_proof, BatchVerificationResult, BatchVerifier, VerifiedAggregate,
    MAX_BATCH_PROOF_SIZE,
};
