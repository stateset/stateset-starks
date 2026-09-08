//! VES STARK AIR (Algebraic Intermediate Representation)
//!
//! This crate defines the constraint systems for VES compliance proofs.
//! Phase 1 implements per-event compliance proofs, starting with the
//! `aml.threshold` policy.
//!
//! # Architecture
//!
//! The AIR is structured as:
//! - `compliance`: Main compliance AIR that orchestrates sub-AIRs
//! - `policies/aml_threshold`: AML threshold policy constraints
//! - `policies/order_total_cap`: Order total cap policy constraints
//! - `policy`: Unified runtime policy abstraction, including `agent.authorization.v1`
//! - `rescue_air`: Rescue-Prime hash constraints (for witness commitment binding)
//! - `range_check`: Range proof constraints for u32 limbs
//! - `trace`: Trace layout and column definitions

// Crate-level lints.
//
// `forbid(unsafe_code)` is meaningful here rather than decorative: this crate
// contains no `unsafe`, and the only crate in the workspace that does
// (`ves-stark-zig`, the C FFI surface) is deliberately excluded. `forbid` — not
// `deny` — so it cannot be locally overridden by an `allow` attribute.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod compliance;
pub mod options;
pub mod policies;
pub mod policy;
pub mod proof_validation;
pub mod range_check;
pub mod rescue_air;
pub mod trace;

pub use compliance::ComplianceAir;
pub use options::ProofOptions;
pub use policy::{ComparisonType, Policy, PolicyError};
pub use range_check::{is_valid_u32, validate_limbs};
pub use trace::{TraceInfo, TRACE_WIDTH};
