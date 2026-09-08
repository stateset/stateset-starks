//! Regenerate the independently checked commerce V2 interoperability fixture.
use ed25519_dalek::SigningKey;
use uuid::Uuid;
use ves_stark_commerce::{
    approval::{ApprovalTerms, SignedApproval},
    refund::{RefundState, RefundTransition},
    CommerceApproval, CommerceOperation, CommerceRequest,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let request = CommerceRequest {
        state_transition_hash: None,
        event_id: Uuid::from_u128(3),
        tenant_id: Uuid::from_u128(1),
        store_id: Uuid::from_u128(2),
        sequence_number: 9007199254740993,
        operation: CommerceOperation::Refund,
        reference: "capture-vector".into(),
        currency: "USD".into(),
        decimal_places: 2,
        cap: u64::MAX,
    };
    let state = RefundState {
        tenant_id: request.tenant_id,
        store_id: request.store_id,
        capture_id: request.reference.clone(),
        currency: request.currency.clone(),
        decimal_places: 2,
        captured: u64::MAX,
        refunded: 0,
        version: u64::MAX - 1,
    };
    let transition = RefundTransition::new(state.clone(), 9007199254740993)?;
    let key = SigningKey::from_bytes(&[7; 32]);
    let signed = SignedApproval::sign(
        ApprovalTerms {
            approval: CommerceApproval {
                request: request.clone(),
                payload_hash: "11".repeat(32),
            },
            key_id: "vector-key".into(),
            policy_version: 9007199254740993,
            nonce: Uuid::from_u128(4),
            not_before: 100,
            expires_at: u64::MAX,
        },
        &key,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
         "wireVersion":2,"request":request,"contextHash":request.context_hash()?.to_hex(),
         "state":state,"stateHash":state.commitment()?,"transition":transition,"transitionHash":transition.commitment()?,
         "signedApproval":signed,"publicKeyHex":hex::encode(key.verifying_key().to_bytes())
        }))?
    );
    Ok(())
}
