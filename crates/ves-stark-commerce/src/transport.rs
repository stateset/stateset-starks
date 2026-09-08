//! Optional compact JSON transport for disclosed proofs.
//!
//! This changes only the transport envelope. Proof bytes, Commerce V2 public
//! inputs, commitments, signatures, and verification are unchanged. Decoding
//! does not verify a proof or authenticate the enclosed context.

use crate::{refund::RefundProof, CommerceProof};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use ves_stark_primitives::CompliancePublicInputs;
use ves_stark_verifier::MAX_PROOF_SIZE;

/// Compact transport revision, independent of Commerce V2 and the STARK AIR.
pub const TRANSPORT_VERSION: u32 = 1;
/// Maximum public-context overhead for either proof transport.
pub const MAX_CONTEXT_BYTES: usize = 16 * 1024;
/// Maximum accepted legacy JSON document, including byte-array whitespace.
pub const MAX_PROOF_JSON_BYTES: usize = MAX_PROOF_SIZE * 8 + MAX_CONTEXT_BYTES;
/// Maximum compact JSON document, including context and envelope fields.
pub const MAX_COMPACT_JSON_BYTES: usize = MAX_BASE64_BYTES + MAX_CONTEXT_BYTES;
const MAX_BASE64_BYTES: usize = MAX_PROOF_SIZE.div_ceil(3) * 4;
const COMMERCE_FORMAT: &str = "stateset-commerce-proof";
const REFUND_FORMAT: &str = "stateset-refund-proof";

/// A transport rejection, before any cryptographic verification is attempted.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The document or decoded proof exceeds a fixed resource bound.
    #[error("proof transport exceeds its byte limit")]
    TooLarge,
    /// A format or revision is unknown, or does not match the requested proof type.
    #[error("unsupported proof transport format or version")]
    UnsupportedFormat,
    /// Invalid JSON, duplicate fields, noncanonical base64, or invalid typed fields.
    #[error("invalid proof transport: {0}")]
    InvalidDocument(#[from] serde_json::Error),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompactProof {
    #[serde(with = "proof_base64")]
    proof_bytes_base64: Vec<u8>,
    #[serde(with = "crate::wire::cap_public_inputs")]
    public_inputs: CompliancePublicInputs,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompactCommerce {
    format: String,
    version: u32,
    proof: CompactProof,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompactRefund {
    format: String,
    version: u32,
    transition: crate::refund::RefundTransition,
    proof: CompactProof,
}

// Ignore other fields during dispatch, then deserialize the selected concrete
// type directly from the original bytes. In particular, never round-trip through
// Value: doing so would silently discard duplicate fields before validation.
#[derive(Deserialize)]
struct Probe {
    format: Option<String>,
    version: Option<u32>,
}

fn is_compact(bytes: &[u8], expected_format: &str) -> Result<bool, TransportError> {
    if bytes.len() > MAX_PROOF_JSON_BYTES {
        return Err(TransportError::TooLarge);
    }
    let probe: Probe = serde_json::from_slice(bytes)?;
    match probe.format {
        None => Ok(false),
        Some(format) => {
            if format != expected_format || probe.version != Some(TRANSPORT_VERSION) {
                return Err(TransportError::UnsupportedFormat);
            }
            if bytes.len() > MAX_COMPACT_JSON_BYTES {
                return Err(TransportError::TooLarge);
            }
            Ok(true)
        }
    }
}

impl From<CompactProof> for CommerceProof {
    fn from(proof: CompactProof) -> Self {
        Self {
            proof_bytes: proof.proof_bytes_base64,
            public_inputs: proof.public_inputs,
        }
    }
}

fn compact(proof: &CommerceProof) -> Result<CompactProof, TransportError> {
    check_proof(proof)?;
    Ok(CompactProof {
        proof_bytes_base64: proof.proof_bytes.clone(),
        public_inputs: proof.public_inputs.clone(),
    })
}

fn check_proof(proof: &CommerceProof) -> Result<(), TransportError> {
    if proof.proof_bytes.len() > MAX_PROOF_SIZE {
        return Err(TransportError::TooLarge);
    }
    Ok(())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, TransportError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_COMPACT_JSON_BYTES {
        return Err(TransportError::TooLarge);
    }
    Ok(bytes)
}

impl CommerceProof {
    /// Encode a versioned compact envelope with canonical padded base64.
    /// This preserves the exact proof bytes and does not add confidentiality.
    pub fn to_compact_json(&self) -> Result<Vec<u8>, TransportError> {
        encode(&CompactCommerce {
            format: COMMERCE_FORMAT.into(),
            version: TRANSPORT_VERSION,
            proof: compact(self)?,
        })
    }

    /// Decode bounded legacy Commerce V2 JSON or the compact envelope. Unknown
    /// formats/versions are rejected. Verify against independently trusted approval
    /// context after decoding; successful decoding is not proof verification.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TransportError> {
        let proof = if is_compact(bytes, COMMERCE_FORMAT)? {
            let envelope: CompactCommerce = serde_json::from_slice(bytes)?;
            envelope.proof.into()
        } else {
            serde_json::from_slice(bytes)?
        };
        check_proof(&proof)?;
        Ok(proof)
    }
}

impl RefundProof {
    /// Encode the disclosed transition and exact proof in a compact envelope.
    pub fn to_compact_json(&self) -> Result<Vec<u8>, TransportError> {
        encode(&CompactRefund {
            format: REFUND_FORMAT.into(),
            version: TRANSPORT_VERSION,
            transition: self.transition.clone(),
            proof: compact(&self.proof)?,
        })
    }

    /// Decode bounded legacy Commerce V2 refund JSON or its compact envelope.
    /// Signature, predecessor, accounting, and STARK checks remain the caller's
    /// responsibility through `verify_disclosed` or the ledger's `apply_refund`.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TransportError> {
        let proof: Self = if is_compact(bytes, REFUND_FORMAT)? {
            let envelope: CompactRefund = serde_json::from_slice(bytes)?;
            Self {
                transition: envelope.transition,
                proof: envelope.proof.into(),
            }
        } else {
            serde_json::from_slice(bytes)?
        };
        check_proof(&proof.proof)?;
        Ok(proof)
    }
}

mod proof_base64 {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if bytes.len() > MAX_PROOF_SIZE {
            return Err(serde::ser::Error::custom("proof exceeds byte limit"));
        }
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() > MAX_BASE64_BYTES {
            return Err(serde::de::Error::custom("base64 proof exceeds byte limit"));
        }
        // STANDARD rejects missing/excess padding, whitespace, URL-safe alphabet,
        // and nonzero unused trailing bits. Bound before decoding/allocation.
        let bytes = STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        if bytes.len() > MAX_PROOF_SIZE {
            return Err(serde::de::Error::custom("decoded proof exceeds byte limit"));
        }
        Ok(bytes)
    }
}
