#![cfg(feature = "ledger")]
use ed25519_dalek::SigningKey;
use uuid::Uuid;
use ves_stark_commerce::{
    approval::{ApprovalAuthority, ApprovalTerms, SignedApproval},
    ledger::{LedgerError, RefundLedger},
    refund::{prove_refund_disclosed, RefundState},
    CommerceApproval,
};
fn state() -> RefundState {
    RefundState {
        tenant_id: Uuid::from_u128(1),
        store_id: Uuid::from_u128(2),
        capture_id: "capture".into(),
        currency: "USD".into(),
        decimal_places: 2,
        captured: 10000,
        refunded: 0,
        version: 0,
    }
}
fn authority() -> ApprovalAuthority {
    ApprovalAuthority {
        key_id: "test".into(),
        public_key: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
        tenant_id: state().tenant_id,
        store_id: state().store_id,
        policy_version: 1,
        not_before: 0,
        expires_at: 10000,
        revoked: false,
    }
}
fn sign(approval: CommerceApproval) -> SignedApproval {
    SignedApproval::sign(
        ApprovalTerms {
            approval,
            key_id: "test".into(),
            policy_version: 1,
            nonce: Uuid::new_v4(),
            not_before: 0,
            expires_at: 10000,
        },
        &SigningKey::from_bytes(&[7; 32]),
    )
    .unwrap()
}
fn reserve(ledger: &mut RefundLedger, amount: u64) -> String {
    let s = ledger
        .state(state().tenant_id, state().store_id, "capture")
        .unwrap();
    let (p, a) = prove_refund_disclosed(s, amount, Uuid::new_v4(), 1).unwrap();
    ledger
        .apply_refund(&p, &sign(a), &authority(), 100)
        .unwrap()
        .idempotency_key
}
struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("stark-recovery-{}", Uuid::new_v4()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn db(&self) -> std::path::PathBuf {
        self.0.join("ledger.db")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn ledger(s: &Scratch) -> RefundLedger {
    let l = RefundLedger::open(s.db()).unwrap();
    l.register_capture(&state()).unwrap();
    l
}

#[test]
fn claims_are_exclusive_expire_and_fence_stale_workers() {
    let s = Scratch::new();
    let mut first = ledger(&s);
    let key = reserve(&mut first, 100);
    let mut second = RefundLedger::open(s.db()).unwrap();
    let a = first.claim_pending(100, 10, 1).unwrap().pop().unwrap();
    assert!(second.claim_pending(109, 10, 1).unwrap().is_empty());
    let b = second.claim_pending(110, 10, 1).unwrap().pop().unwrap();
    assert_eq!(a.execution, b.execution);
    assert_ne!(a.lease_token, b.lease_token);
    assert_eq!(b.attempts, 2);
    assert!(first
        .complete_claim(&key, a.lease_token, 111, "success")
        .is_err());
    assert!(first
        .retry_claim(&key, a.lease_token, 111, 120, "timeout")
        .is_err());
    assert!(first
        .fail_claim(&key, a.lease_token, 111, "declined")
        .is_err());
    assert!(first.mark_executed(&key, "bypass").is_err());
    second
        .complete_claim(&key, b.lease_token, 111, "success")
        .unwrap();
    second
        .complete_claim(&key, b.lease_token, 200, "success")
        .unwrap();
    assert!(second
        .complete_claim(&key, b.lease_token, 200, "different")
        .is_err());
    assert!(second.claim_pending(201, 10, 100).unwrap().is_empty());
    assert!(second.prepare_compensation(&key).is_err());
}

#[test]
fn retries_are_scheduled_and_do_not_starve_later_requests() {
    let s = Scratch::new();
    let mut l = ledger(&s);
    let first = reserve(&mut l, 100);
    let second = reserve(&mut l, 100);
    let a = l.claim_pending(100, 10, 1).unwrap().pop().unwrap();
    assert_eq!(a.execution.idempotency_key, first);
    l.retry_claim(&first, a.lease_token, 101, 200, "unknown response")
        .unwrap();
    let b = l.claim_pending(102, 10, 1).unwrap().pop().unwrap();
    assert_eq!(b.execution.idempotency_key, second);
    l.complete_claim(&second, b.lease_token, 103, "provider-ok")
        .unwrap();
    assert!(l.claim_pending(199, 10, 100).unwrap().is_empty());
    assert_eq!(
        l.claim_pending(200, 10, 100).unwrap()[0]
            .execution
            .idempotency_key,
        first
    );
    assert_eq!(
        l.state(state().tenant_id, state().store_id, "capture")
            .unwrap()
            .refunded,
        200
    );
}

#[test]
fn failed_refunds_require_signed_atomic_compensation_and_cannot_reexecute() {
    let s = Scratch::new();
    let mut l = ledger(&s);
    let key = reserve(&mut l, 700);
    let claim = l.claim_pending(100, 30, 1).unwrap().pop().unwrap();
    l.fail_claim(&key, claim.lease_token, 101, "provider-declined-1")
        .unwrap();
    assert!(l.pending(100).unwrap().is_empty());
    assert_eq!(
        l.state(state().tenant_id, state().store_id, "capture")
            .unwrap()
            .refunded,
        700
    );
    let old = l.prepare_compensation(&key).unwrap();
    let old_sig = sign(old.approval(Uuid::new_v4(), 2).unwrap());
    let _later = reserve(&mut l, 300);
    assert!(matches!(
        l.apply_compensation(&old, &old_sig, &authority(), 102),
        Err(LedgerError::StaleState)
    ));
    let comp = l.prepare_compensation(&key).unwrap();
    let signed = sign(comp.approval(Uuid::new_v4(), 3).unwrap());
    let mut wrong = comp.clone();
    wrong.after.refunded = 0;
    assert!(l
        .apply_compensation(&wrong, &signed, &authority(), 103)
        .is_err());
    let mut revoked = authority();
    revoked.revoked = true;
    assert!(l.apply_compensation(&comp, &signed, &revoked, 103).is_err());
    // Failure after the balance UPDATE must roll back both balance and consumption.
    let db = rusqlite::Connection::open(s.db()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_comp BEFORE INSERT ON refund_consumptions WHEN NEW.kind='compensation' BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    assert!(l
        .apply_compensation(&comp, &signed, &authority(), 103)
        .is_err());
    assert_eq!(
        l.state(state().tenant_id, state().store_id, "capture")
            .unwrap(),
        comp.before
    );
    db.execute_batch("DROP TRIGGER fail_comp;").unwrap();
    l.apply_compensation(&comp, &signed, &authority(), 103)
        .unwrap();
    assert_eq!(
        l.state(state().tenant_id, state().store_id, "capture")
            .unwrap(),
        comp.after
    );
    assert_eq!(comp.after.refunded, 300);
    assert_eq!(comp.after.version, 3);
    assert!(matches!(
        l.apply_compensation(&comp, &signed, &authority(), 104),
        Err(LedgerError::AlreadyConsumed)
    ));
    assert!(l
        .complete_claim(&key, claim.lease_token, 104, "late-success")
        .is_err());
    assert!(l.mark_executed(&key, "late-success").is_err());
    assert!(l.prepare_compensation(&key).is_err());
    // Compensation and refund approvals share the nonce namespace.
    let (p, a) = prove_refund_disclosed(comp.after, 100, Uuid::new_v4(), 4).unwrap();
    let mut replay = sign(a);
    replay.terms.nonce = signed.terms.nonce;
    replay = SignedApproval::sign(replay.terms, &SigningKey::from_bytes(&[7; 32])).unwrap();
    assert!(matches!(
        l.apply_refund(&p, &replay, &authority(), 105),
        Err(LedgerError::AlreadyConsumed)
    ));
}

fn v1_database(path: &std::path::Path, corrupt: bool) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("PRAGMA application_id=1397969478;PRAGMA user_version=1;
 CREATE TABLE refund_captures(tenant TEXT,store TEXT,capture TEXT,commitment TEXT,state_json TEXT,PRIMARY KEY(tenant,store,capture));
 CREATE TABLE refund_consumptions(tenant TEXT,store TEXT,event TEXT,nonce TEXT,signed_approval TEXT,refund_proof TEXT,PRIMARY KEY(tenant,store,event),UNIQUE(tenant,store,nonce));
 CREATE TABLE refund_outbox(idempotency_key TEXT PRIMARY KEY,execution_json TEXT,provider_reference TEXT);").unwrap();
    let mut st = state();
    st.captured = u64::MAX;
    st.refunded = 700;
    let mut json = serde_json::to_value(&st).unwrap();
    for (key, value) in [
        ("captured", st.captured),
        ("refunded", st.refunded),
        ("version", st.version),
    ] {
        json[key] = serde_json::json!(value);
    }
    let hash = ves_stark_primitives::Hash256::sha256_with_domain(
        b"STATESET_REFUND_STATE_V1",
        &serde_jcs::to_vec(&json).unwrap(),
    )
    .to_hex();
    db.execute(
        "INSERT INTO refund_captures VALUES (?1,?2,?3,?4,?5)",
        rusqlite::params![
            st.tenant_id.to_string(),
            st.store_id.to_string(),
            st.capture_id,
            if corrupt { "bad" } else { &hash },
            json.to_string()
        ],
    )
    .unwrap();
    let execution = serde_json::json!({"idempotencyKey":"keep-key","eventId":Uuid::from_u128(3),"tenantId":st.tenant_id,"storeId":st.store_id,"captureId":st.capture_id,"amount":700,"currency":"USD","decimalPlaces":2,"afterCommitment":hash});
    db.execute(
        "INSERT INTO refund_outbox VALUES ('keep-key',?1,NULL)",
        [execution.to_string()],
    )
    .unwrap();
    db.execute("INSERT INTO refund_consumptions VALUES ('t','s','e','n','original signature','original proof')",[]).unwrap();
}

#[test]
fn explicit_migration_preserves_evidence_idempotency_keys_and_full_u64_values() {
    let s = Scratch::new();
    v1_database(&s.db(), false);
    assert!(matches!(
        RefundLedger::open(s.db()),
        Err(LedgerError::UnsupportedSchema)
    ));
    RefundLedger::migrate_v1(s.db()).unwrap();
    let l = RefundLedger::open(s.db()).unwrap();
    assert_eq!(
        l.state(state().tenant_id, state().store_id, "capture")
            .unwrap()
            .captured,
        u64::MAX
    );
    assert_eq!(l.pending(10).unwrap()[0].idempotency_key, "keep-key");
    let db = rusqlite::Connection::open(s.db()).unwrap();
    let evidence: (String, String) = db
        .query_row(
            "SELECT signed_approval,refund_proof FROM refund_consumptions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        evidence,
        ("original signature".into(), "original proof".into())
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM refund_migrations", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(RefundLedger::migrate_v1(s.db()).is_err());
}

#[test]
fn corrupt_v1_migration_rolls_back_schema_and_data() {
    let s = Scratch::new();
    v1_database(&s.db(), true);
    assert!(RefundLedger::migrate_v1(s.db()).is_err());
    let db = rusqlite::Connection::open(s.db()).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='refund_migrations'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn concurrent_workers_partition_claims_and_recover_crashed_workers_without_reexecution() {
    use std::{collections::HashSet, sync::Barrier, thread};
    let scratch = Scratch::new();
    let mut ledger = ledger(&scratch);
    let expected: HashSet<_> = (0..12).map(|_| reserve(&mut ledger, 100)).collect();
    let workers: Vec<_> = (0..4)
        .map(|_| RefundLedger::open(scratch.db()).unwrap())
        .collect();
    let barrier = Barrier::new(workers.len());
    let claims = thread::scope(|scope| {
        let handles: Vec<_> = workers
            .into_iter()
            .map(|mut worker| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    worker.claim_pending(100, 60, 3).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(claims.len(), expected.len());
    assert_eq!(
        claims
            .iter()
            .map(|c| c.execution.idempotency_key.clone())
            .collect::<HashSet<_>>(),
        expected
    );
    assert!(claims.iter().all(|c| c.attempts == 1));
    // Half the workers confirm success. The rest disappear without acknowledging.
    for claim in &claims[..6] {
        ledger
            .complete_claim(
                &claim.execution.idempotency_key,
                claim.lease_token,
                110,
                "provider-success",
            )
            .unwrap();
    }
    assert!(ledger.claim_pending(159, 60, 100).unwrap().is_empty());
    let recovered = ledger.claim_pending(160, 60, 100).unwrap();
    assert_eq!(recovered.len(), 6);
    for claim in recovered {
        let key = &claim.execution.idempotency_key;
        let old = claims
            .iter()
            .find(|c| &c.execution.idempotency_key == key)
            .unwrap();
        assert_eq!(claim.execution, old.execution);
        assert_ne!(claim.lease_token, old.lease_token);
        assert_eq!(claim.attempts, 2);
        assert!(ledger
            .complete_claim(key, old.lease_token, 161, "stale-worker")
            .is_err());
        ledger
            .complete_claim(key, claim.lease_token, 161, "provider-success")
            .unwrap();
    }
    assert!(ledger.pending(100).unwrap().is_empty());
    assert!(ledger.claim_pending(1000, 60, 100).unwrap().is_empty());
    assert_eq!(
        ledger
            .state(state().tenant_id, state().store_id, "capture")
            .unwrap()
            .refunded,
        1200
    );
}
