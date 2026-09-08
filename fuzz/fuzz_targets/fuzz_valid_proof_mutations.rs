//! Mutate complete, fixed valid proofs so coverage reaches verification internals.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ves_stark_air::Policy;
mod common;
mod proof_seeds;
fuzz_target!(|data: &[u8]| {
    let Some((&kind, mutations)) = data.split_first() else {
        return;
    };
    let s = proof_seeds::seeds();
    let batch = kind & 1 != 0;
    let mut proof = if batch {
        s.batch_proof.clone()
    } else {
        s.proof.clone()
    };
    // Five-byte edits: a little-endian offset and its replacement byte. Small
    // offsets directly exercise the header; modulo also explores the full body.
    for edit in mutations.chunks_exact(5).take(128) {
        let offset = u32::from_le_bytes(edit[..4].try_into().unwrap()) as usize % proof.len();
        proof[offset] = edit[4];
    }
    if kind & 2 != 0 {
        proof.extend_from_slice(&mutations[..mutations.len().min(64)]);
    }
    let _ = common::assert_no_panic_escapes(|| {
        if batch {
            ves_stark_batch::verify_batch_proof(&proof, &s.batch)
                .map(|r| r.valid)
                .map_err(|e| e.to_string())
        } else {
            ves_stark_verifier::verify_compliance_proof(
                &proof,
                &s.event,
                &Policy::order_total_cap(1000),
                &s.commitment,
            )
            .map(|r| r.valid)
            .map_err(|e| e.to_string())
        }
    });
});
