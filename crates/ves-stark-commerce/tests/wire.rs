use ves_stark_commerce::{
    approval::{ApprovalAuthority, SignedApproval},
    prepare_cap_proof_disclosed,
    refund::{RefundState, RefundTransition},
    CommerceApproval, CommerceProof, CommerceRequest,
};
#[test]
fn v2_golden_vectors_match_rust_and_preserve_u64_boundaries() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/commerce-v2.json")).unwrap();
    let request: CommerceRequest = serde_json::from_value(v["request"].clone()).unwrap();
    assert_eq!(request.cap, u64::MAX);
    assert_eq!(request.sequence_number, 9007199254740993);
    assert_eq!(request.context_hash().unwrap().to_hex(), v["contextHash"]);
    let state: RefundState = serde_json::from_value(v["state"].clone()).unwrap();
    assert_eq!(state.commitment().unwrap(), v["stateHash"]);
    let transition: RefundTransition = serde_json::from_value(v["transition"].clone()).unwrap();
    assert_eq!(transition.commitment().unwrap(), v["transitionHash"]);
    let signed: SignedApproval = serde_json::from_value(v["signedApproval"].clone()).unwrap();
    let mut public_key = [0; 32];
    hex::decode_to_slice(v["publicKeyHex"].as_str().unwrap(), &mut public_key).unwrap();
    signed
        .verify(
            &ApprovalAuthority {
                key_id: "vector-key".into(),
                public_key,
                tenant_id: request.tenant_id,
                store_id: request.store_id,
                policy_version: 9007199254740993,
                not_before: 0,
                expires_at: u64::MAX,
                revoked: false,
            },
            100,
        )
        .unwrap();
    // Full proof transport uses strings even inside its nested low-level VES inputs.
    let prepared = prepare_cap_proof_disclosed(100, &request).unwrap();
    let approval = prepared.approval();
    let proof = prepared.prove().unwrap();
    let value = serde_json::to_value(&proof).unwrap();
    assert_eq!(value["publicInputs"]["sequenceNumber"], "9007199254740993");
    assert_eq!(
        value["publicInputs"]["policyParams"]["cap"],
        u64::MAX.to_string()
    );
    let decoded: CommerceProof = serde_json::from_value(value).unwrap();
    assert!(approval.verify_disclosed(&decoded).unwrap().valid);
    let decoded_approval: CommerceApproval =
        serde_json::from_str(&serde_json::to_string(&approval).unwrap()).unwrap();
    assert_eq!(decoded_approval, approval);
}
#[test]
fn v2_rejects_numeric_and_noncanonical_integer_encodings() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/commerce-v2.json")).unwrap();
    for invalid in [
        serde_json::json!(1),
        serde_json::json!(9007199254740992u64),
        serde_json::json!(1.5),
        serde_json::json!("01"),
        serde_json::json!("+1"),
        serde_json::json!("1e3"),
        serde_json::json!(" 1"),
        serde_json::json!("18446744073709551616"),
        serde_json::json!(""),
    ] {
        let mut request = v["request"].clone();
        request["cap"] = invalid;
        assert!(serde_json::from_value::<CommerceRequest>(request).is_err());
    }
}
