//! Durable disclosed refund reservation and transactional outbox.
//!
//! The database and authority configuration are trusted. Capture ingestion must be
//! authenticated externally. Remote payment execution is at-least-once: workers
//! must pass the stable idempotency key to the payment provider before marking done.

use crate::{
    approval::{ApprovalAuthority, SignedApproval},
    refund::{RefundProof, RefundState},
    CommerceApproval, CommerceError, CommerceOperation, CommerceRequest,
};
#[path = "ledger_migration.rs"]
mod migration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use uuid::Uuid;
use ves_stark_primitives::hash::Hash256;

/// Ledger failures; failed transactions do not reserve money or consume approvals.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// Cryptographic or business validation failed.
    #[error(transparent)]
    Commerce(#[from] CommerceError),
    /// Database access failed.
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    /// Stored or submitted JSON was malformed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// An event or nonce has already been consumed.
    #[error("refund event or approval nonce already consumed")]
    AlreadyConsumed,
    /// Another refund advanced this capture state.
    #[error("capture state is missing or stale; obtain a new approval")]
    StaleState,
    /// Invalid outbox operation.
    #[error("invalid outbox operation")]
    InvalidOutbox,
    /// The database belongs to another application or an unsupported schema revision.
    #[error("not a supported StateSet refund ledger database")]
    UnsupportedSchema,
}

/// Immutable request for a payment worker. All monetary values are public.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefundExecution {
    /// Stable key to pass to the provider on every retry.
    pub idempotency_key: String,
    /// Refund event.
    pub event_id: Uuid,
    /// Tenant scope.
    pub tenant_id: Uuid,
    /// Store scope.
    pub store_id: Uuid,
    /// Original capture identifier.
    pub capture_id: String,
    /// Refund amount in integer currency units.
    #[serde(with = "crate::wire::u64_string")]
    pub amount: u64,
    /// Currency code.
    pub currency: String,
    /// Monetary decimal scale.
    pub decimal_places: u8,
    /// Committed successor balance after this reservation.
    pub after_commitment: String,
}

/// SQLite ledger. Use separate connections per worker; writes serialize through
/// BEGIN IMMEDIATE and the expected state commitment is compared inside the transaction.
pub struct RefundLedger {
    connection: Connection,
}

impl RefundLedger {
    /// Open a durable ledger and initialize its schema. Never uses REPLACE for captures.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        // Check ownership before changing journal mode or creating any tables.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let application_id: i64 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if application_id == 0 && version == 0 {
            let tables: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |r| r.get(0))?;
            if tables != 0 {
                return Err(LedgerError::UnsupportedSchema);
            }
        } else if application_id != 0x53535246 || version != 2 {
            return Err(LedgerError::UnsupportedSchema);
        }
        tx.execute_batch(
            "PRAGMA application_id=1397969478; PRAGMA user_version=2;
            CREATE TABLE IF NOT EXISTS refund_captures (
                tenant TEXT NOT NULL, store TEXT NOT NULL, capture TEXT NOT NULL,
                commitment TEXT NOT NULL, state_json TEXT NOT NULL,
                PRIMARY KEY (tenant, store, capture));
            CREATE TABLE IF NOT EXISTS refund_consumptions (
                tenant TEXT NOT NULL, store TEXT NOT NULL, event TEXT NOT NULL, nonce TEXT NOT NULL,
                signed_approval TEXT NOT NULL, refund_proof TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'refund',
                PRIMARY KEY (tenant, store, event), UNIQUE (tenant, store, nonce));
            CREATE TABLE IF NOT EXISTS refund_outbox (
                idempotency_key TEXT PRIMARY KEY, execution_json TEXT NOT NULL,
                provider_reference TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                lease_token TEXT, lease_until INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT, failure_reference TEXT);
            CREATE INDEX IF NOT EXISTS refund_outbox_ready ON refund_outbox(next_attempt_at, lease_until)
                WHERE status IN ('pending','in_flight');
            CREATE TABLE IF NOT EXISTS refund_migrations (
                tenant TEXT NOT NULL, store TEXT NOT NULL, capture TEXT NOT NULL,
                old_commitment TEXT NOT NULL, old_state_json TEXT NOT NULL,
                new_commitment TEXT NOT NULL, PRIMARY KEY(tenant,store,capture));",
        )?;
        tx.commit()?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        Ok(Self { connection })
    }

    /// Import a captured payment from an authenticated source. Existing captures
    /// cannot be overwritten, including captures with already reserved refunds.
    pub fn register_capture(&self, state: &RefundState) -> Result<(), LedgerError> {
        let commitment = state.commitment()?;
        self.connection.execute(
            "INSERT INTO refund_captures VALUES (?1,?2,?3,?4,?5)",
            params![
                state.tenant_id.to_string(),
                state.store_id.to_string(),
                state.capture_id,
                commitment,
                serde_json::to_string(state)?
            ],
        )?;
        Ok(())
    }

    /// Load the current authenticated local capture state.
    pub fn state(
        &self,
        tenant: Uuid,
        store: Uuid,
        capture: &str,
    ) -> Result<RefundState, LedgerError> {
        let json: String = self.connection.query_row(
            "SELECT state_json FROM refund_captures WHERE tenant=?1 AND store=?2 AND capture=?3",
            params![tenant.to_string(), store.to_string(), capture],
            |row| row.get(0),
        )?;
        Ok(serde_json::from_str(&json)?)
    }

    /// Verify and atomically reserve a refund, consume its event/nonce, and enqueue execution.
    /// `now` must be trusted Unix time, not a value supplied by the submitting prover.
    /// A replay returns AlreadyConsumed; workers retry the persisted outbox request.
    pub fn apply_refund(
        &mut self,
        proof: &RefundProof,
        signed: &SignedApproval,
        authority: &ApprovalAuthority,
        now: u64,
    ) -> Result<RefundExecution, LedgerError> {
        self.apply_refund_profiled(proof, signed, authority, now)
            .map(|(execution, _)| execution)
    }

    /// Reserve a refund while measuring verification, write-lock wait, transaction
    /// body and durable commit independently. Runs the same checks as `apply_refund`.
    pub fn apply_refund_profiled(
        &mut self,
        proof: &RefundProof,
        signed: &SignedApproval,
        authority: &ApprovalAuthority,
        now: u64,
    ) -> Result<(RefundExecution, ReservationTimings), LedgerError> {
        let total_start = std::time::Instant::now();
        let before = &proof.transition.before;
        let before_hash = before.commitment()?;
        proof.verify_disclosed(signed, authority, now, &before_hash)?;
        let verification_us = micros(total_start.elapsed());
        let request = &signed.terms.approval.request;
        let tenant = before.tenant_id.to_string();
        let store = before.store_id.to_string();
        let event = request.event_id.to_string();
        let nonce = signed.terms.nonce.to_string();
        let mut key_input = Vec::with_capacity(48);
        key_input.extend_from_slice(before.tenant_id.as_bytes());
        key_input.extend_from_slice(before.store_id.as_bytes());
        key_input.extend_from_slice(request.event_id.as_bytes());
        let execution = RefundExecution {
            idempotency_key: Hash256::sha256_with_domain(
                b"STATESET_REFUND_EXECUTION_V1",
                &key_input,
            )
            .to_hex(),
            event_id: request.event_id,
            tenant_id: before.tenant_id,
            store_id: before.store_id,
            capture_id: before.capture_id.clone(),
            amount: proof.transition.amount,
            currency: before.currency.clone(),
            decimal_places: before.decimal_places,
            after_commitment: proof.transition.after.commitment()?,
        };
        // Prepare immutable audit records before taking SQLite's write lock.
        let after_json = serde_json::to_string(&proof.transition.after)?;
        let signed_json = serde_json::to_string(signed)?;
        let proof_json = serde_json::to_string(proof)?;
        let execution_json = serde_json::to_string(&execution)?;
        let wait_start = std::time::Instant::now();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lock_wait_us = micros(wait_start.elapsed());
        let body_start = std::time::Instant::now();
        let consumed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM refund_consumptions WHERE tenant=?1 AND store=?2 AND (event=?3 OR nonce=?4))",
            params![tenant, store, event, nonce], |row| row.get(0))?;
        if consumed {
            return Err(LedgerError::AlreadyConsumed);
        }
        let current: Option<String> = tx.query_row(
            "SELECT commitment FROM refund_captures WHERE tenant=?1 AND store=?2 AND capture=?3",
            params![tenant, store, before.capture_id], |row| row.get(0)).optional()?;
        if current.as_deref() != Some(before_hash.as_str()) {
            return Err(LedgerError::StaleState);
        }
        tx.execute("UPDATE refund_captures SET commitment=?4, state_json=?5 WHERE tenant=?1 AND store=?2 AND capture=?3",
            params![tenant, store, before.capture_id, execution.after_commitment, after_json])?;
        tx.execute(
            "INSERT INTO refund_consumptions (tenant,store,event,nonce,signed_approval,refund_proof,kind) VALUES (?1,?2,?3,?4,?5,?6,'refund')",
            params![
                tenant,
                store,
                event,
                nonce,
                signed_json,
                proof_json
            ],
        )?;
        tx.execute(
            "INSERT INTO refund_outbox (idempotency_key, execution_json) VALUES (?1,?2)",
            params![execution.idempotency_key, execution_json],
        )?;
        let transaction_us = micros(body_start.elapsed());
        let commit_start = std::time::Instant::now();
        tx.commit()?;
        let commit_us = micros(commit_start.elapsed());
        Ok((
            execution,
            ReservationTimings {
                verification_us,
                lock_wait_us,
                transaction_us,
                commit_us,
                total_us: micros(total_start.elapsed()),
            },
        ))
    }

    /// Read pending execution requests. Reading does not consume them; a worker
    /// crash leaves them available for retry with the same provider idempotency key.
    pub fn pending(&self, limit: u32) -> Result<Vec<RefundExecution>, LedgerError> {
        if limit == 0 || limit > 1000 {
            return Err(LedgerError::InvalidOutbox);
        }
        let mut statement = self.connection.prepare(
            "SELECT execution_json FROM refund_outbox WHERE status IN ('pending','in_flight') ORDER BY rowid LIMIT ?1")?;
        let rows = statement.query_map([limit], |row| row.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /// Mark execution complete only after the provider confirms success. A retry
    /// with the same reference is idempotent; a different reference is rejected.
    pub fn mark_executed(&self, key: &str, provider_reference: &str) -> Result<(), LedgerError> {
        if provider_reference.is_empty()
            || provider_reference.len() > 256
            || provider_reference.chars().any(char::is_control)
        {
            return Err(LedgerError::InvalidOutbox);
        }
        let changed = self.connection.execute(
            "UPDATE refund_outbox SET provider_reference=?2, status='succeeded' WHERE idempotency_key=?1 AND (status='pending' OR (status='succeeded' AND provider_reference=?2))",
            params![key, provider_reference])?;
        if changed != 1 {
            return Err(LedgerError::InvalidOutbox);
        }
        Ok(())
    }
}

/// A fenced worker claim. Keep the token private to the claiming worker; send
/// only the execution's stable idempotency key to the payment provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimedRefund {
    /// Immutable provider request.
    pub execution: RefundExecution,
    /// Unique token fencing out workers whose leases were replaced.
    pub lease_token: Uuid,
    /// Exclusive lease expiration, in trusted Unix seconds.
    #[serde(with = "crate::wire::u64_string")]
    pub lease_until: u64,
    /// Number of claims made, including recovery of expired leases.
    #[serde(with = "crate::wire::u64_string")]
    pub attempts: u64,
}

/// Disclosed reversal of a definitively failed reservation. Its approval is
/// signed independently, and its predecessor is checked atomically by the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefundCompensation {
    /// Original immutable refund execution request.
    pub execution: RefundExecution,
    /// Authenticated provider evidence of definitive failure, not a timeout.
    pub failure_reference: String,
    /// Current capture state, which may include later refunds.
    pub before: RefundState,
    /// State after releasing precisely this failed reservation.
    pub after: RefundState,
}

impl RefundCompensation {
    /// Verify exact subtraction, version advancement, capture identity and scope.
    pub fn validate(&self) -> Result<(), LedgerError> {
        self.before.validate()?;
        validate_reference(&self.failure_reference)?;
        let e = &self.execution;
        if e.amount == 0
            || e.tenant_id != self.before.tenant_id
            || e.store_id != self.before.store_id
            || e.capture_id != self.before.capture_id
            || e.currency != self.before.currency
            || e.decimal_places != self.before.decimal_places
        {
            return Err(LedgerError::InvalidOutbox);
        }
        let mut expected = self.before.clone();
        expected.refunded = expected
            .refunded
            .checked_sub(e.amount)
            .ok_or(LedgerError::InvalidOutbox)?;
        expected.version = expected
            .version
            .checked_add(1)
            .ok_or(LedgerError::InvalidOutbox)?;
        if expected != self.after {
            return Err(LedgerError::InvalidOutbox);
        }
        self.after.validate()?;
        Ok(())
    }

    /// Exact public approval to sign at trusted reconciliation intake. Uses a
    /// separate transition domain so it cannot authorize an ordinary refund.
    pub fn approval(
        &self,
        event_id: Uuid,
        sequence_number: u64,
    ) -> Result<CommerceApproval, LedgerError> {
        self.validate()?;
        let bytes = serde_jcs::to_vec(self)?;
        let hash = Hash256::sha256_with_domain(b"STATESET_REFUND_COMPENSATION_V2", &bytes).to_hex();
        let request = CommerceRequest {
            state_transition_hash: Some(hash.clone()),
            event_id,
            tenant_id: self.before.tenant_id,
            store_id: self.before.store_id,
            sequence_number,
            operation: CommerceOperation::Refund,
            reference: self.before.capture_id.clone(),
            currency: self.before.currency.clone(),
            decimal_places: self.before.decimal_places,
            cap: self.execution.amount,
        };
        request.validate()?;
        Ok(CommerceApproval {
            request,
            payload_hash: hash,
        })
    }
}

fn db_time(value: u64) -> Result<i64, LedgerError> {
    i64::try_from(value).map_err(|_| LedgerError::InvalidOutbox)
}

fn validate_reference(value: &str) -> Result<(), LedgerError> {
    if value.is_empty()
        || value.len() > 256
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(LedgerError::InvalidOutbox);
    }
    Ok(())
}

impl RefundLedger {
    /// Claim due requests atomically, reclaiming expired worker leases. Use a
    /// trusted clock and a lease of 1..=3600 seconds. Provider retries MUST use
    /// the same idempotency key, including after a lease expires.
    pub fn claim_pending(
        &mut self,
        now: u64,
        lease_seconds: u64,
        limit: u32,
    ) -> Result<Vec<ClaimedRefund>, LedgerError> {
        if !(1..=1000).contains(&limit) || !(1..=3600).contains(&lease_seconds) {
            return Err(LedgerError::InvalidOutbox);
        }
        let lease_until = now
            .checked_add(lease_seconds)
            .ok_or(LedgerError::InvalidOutbox)?;
        let (time, until) = (db_time(now)?, db_time(lease_until)?);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows: Vec<(String, String, i64)> = {
            let mut stmt = tx.prepare("SELECT idempotency_key,execution_json,attempts FROM refund_outbox
                WHERE (status='pending' AND next_attempt_at<=?1) OR (status='in_flight' AND lease_until<=?1)
                ORDER BY rowid LIMIT ?2")?;
            let rows = stmt.query_map(params![time, limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let mut claims = Vec::with_capacity(rows.len());
        for (key, json, attempts) in rows {
            let attempts = attempts
                .checked_add(1)
                .filter(|a| *a > 0)
                .ok_or(LedgerError::InvalidOutbox)?;
            let token = Uuid::new_v4();
            tx.execute("UPDATE refund_outbox SET status='in_flight',lease_token=?2,lease_until=?3,attempts=?4 WHERE idempotency_key=?1",
                params![key, token.to_string(), until, attempts])?;
            claims.push(ClaimedRefund {
                execution: serde_json::from_str(&json)?,
                lease_token: token,
                lease_until,
                attempts: attempts as u64,
            });
        }
        tx.commit()?;
        Ok(claims)
    }

    /// Schedule a retry after a transient or ambiguous provider response. Funds
    /// remain reserved. Expired/replaced tokens cannot modify the request.
    pub fn retry_claim(
        &self,
        key: &str,
        token: Uuid,
        now: u64,
        next_attempt_at: u64,
        reason: &str,
    ) -> Result<(), LedgerError> {
        validate_reference(reason)?;
        if next_attempt_at < now {
            return Err(LedgerError::InvalidOutbox);
        }
        let changed = self.connection.execute("UPDATE refund_outbox SET status='pending',lease_token=NULL,lease_until=0,next_attempt_at=?4,last_error=?5
            WHERE idempotency_key=?1 AND status='in_flight' AND lease_token=?2 AND lease_until>?3",
            params![key,token.to_string(),db_time(now)?,db_time(next_attempt_at)?,reason])?;
        if changed != 1 {
            return Err(LedgerError::InvalidOutbox);
        }
        Ok(())
    }

    /// Record confirmed provider success using the active lease. An identical
    /// completion is idempotent even after its original lease deadline.
    pub fn complete_claim(
        &self,
        key: &str,
        token: Uuid,
        now: u64,
        provider_reference: &str,
    ) -> Result<(), LedgerError> {
        validate_reference(provider_reference)?;
        let changed = self.connection.execute("UPDATE refund_outbox SET status='succeeded',provider_reference=?4
            WHERE idempotency_key=?1 AND lease_token=?2 AND
            ((status='in_flight' AND lease_until>?3) OR (status='succeeded' AND provider_reference=?4))",
            params![key,token.to_string(),db_time(now)?,provider_reference])?;
        if changed != 1 {
            return Err(LedgerError::InvalidOutbox);
        }
        Ok(())
    }

    /// Record externally authenticated, definitive provider failure. Never call
    /// for a timeout/unknown result; reconcile those with the provider first.
    /// This stops retries but does NOT release the reservation.
    pub fn fail_claim(
        &self,
        key: &str,
        token: Uuid,
        now: u64,
        failure_reference: &str,
    ) -> Result<(), LedgerError> {
        validate_reference(failure_reference)?;
        let changed = self.connection.execute("UPDATE refund_outbox SET status='failed',failure_reference=?4
            WHERE idempotency_key=?1 AND lease_token=?2 AND
            ((status='in_flight' AND lease_until>?3) OR (status='failed' AND failure_reference=?4))",
            params![key,token.to_string(),db_time(now)?,failure_reference])?;
        if changed != 1 {
            return Err(LedgerError::InvalidOutbox);
        }
        Ok(())
    }

    /// Prepare compensation for a recorded terminal failure using current local
    /// state. Trusted intake must sign its `approval` before applying it.
    pub fn prepare_compensation(&self, key: &str) -> Result<RefundCompensation, LedgerError> {
        let (json,failure_reference): (String,String) = self.connection.query_row(
            "SELECT execution_json,failure_reference FROM refund_outbox WHERE idempotency_key=?1 AND status='failed'",
            [key], |r| Ok((r.get(0)?,r.get(1)?)))?;
        let execution: RefundExecution = serde_json::from_str(&json)?;
        let before = self.state(
            execution.tenant_id,
            execution.store_id,
            &execution.capture_id,
        )?;
        let mut after = before.clone();
        after.refunded = after
            .refunded
            .checked_sub(execution.amount)
            .ok_or(LedgerError::InvalidOutbox)?;
        after.version = after
            .version
            .checked_add(1)
            .ok_or(LedgerError::InvalidOutbox)?;
        let compensation = RefundCompensation {
            execution,
            failure_reference,
            before,
            after,
        };
        compensation.validate()?;
        Ok(compensation)
    }

    /// Authenticate and atomically release a failed reservation. Consumes a new
    /// event and nonce in the SAME namespace as refunds, advances the state
    /// version, and prevents the failed execution from ever being retried.
    pub fn apply_compensation(
        &mut self,
        compensation: &RefundCompensation,
        signed: &SignedApproval,
        authority: &ApprovalAuthority,
        now: u64,
    ) -> Result<(), LedgerError> {
        signed.verify(authority, now)?;
        let request = &signed.terms.approval.request;
        if compensation.approval(request.event_id, request.sequence_number)?
            != signed.terms.approval
        {
            return Err(LedgerError::InvalidOutbox);
        }
        let before_hash = compensation.before.commitment()?;
        let after_hash = compensation.after.commitment()?;
        let tenant = request.tenant_id.to_string();
        let store = request.store_id.to_string();
        let event = request.event_id.to_string();
        let nonce = signed.terms.nonce.to_string();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let consumed: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM refund_consumptions WHERE tenant=?1 AND store=?2 AND (event=?3 OR nonce=?4))",
            params![tenant,store,event,nonce], |r| r.get(0))?;
        if consumed {
            return Err(LedgerError::AlreadyConsumed);
        }
        let stored: Option<(String,String)> = tx.query_row(
            "SELECT execution_json,failure_reference FROM refund_outbox WHERE idempotency_key=?1 AND status='failed'",
            [&compensation.execution.idempotency_key], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((json, reference)) = stored else {
            return Err(LedgerError::InvalidOutbox);
        };
        if serde_json::from_str::<RefundExecution>(&json)? != compensation.execution
            || reference != compensation.failure_reference
        {
            return Err(LedgerError::InvalidOutbox);
        }
        let changed = tx.execute(
            "UPDATE refund_captures SET commitment=?4,state_json=?5
            WHERE tenant=?1 AND store=?2 AND capture=?3 AND commitment=?6",
            params![
                tenant,
                store,
                compensation.before.capture_id,
                after_hash,
                serde_json::to_string(&compensation.after)?,
                before_hash
            ],
        )?;
        if changed != 1 {
            return Err(LedgerError::StaleState);
        }
        tx.execute("INSERT INTO refund_consumptions (tenant,store,event,nonce,signed_approval,refund_proof,kind) VALUES (?1,?2,?3,?4,?5,?6,'compensation')",
            params![tenant,store,event,nonce,serde_json::to_string(signed)?,serde_json::to_string(compensation)?])?;
        tx.execute(
            "UPDATE refund_outbox SET status='compensated' WHERE idempotency_key=?1",
            [&compensation.execution.idempotency_key],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// Microsecond measurements from the real durable reservation path. These are
/// diagnostics for a particular host/load/build, not production latency promises.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservationTimings {
    /// Signature, accounting and STARK verification.
    pub verification_us: u64,
    /// Time waiting to acquire SQLite's immediate write transaction.
    pub lock_wait_us: u64,
    /// Replay/state checks and writes before commit; JSON is prepared beforehand.
    pub transaction_us: u64,
    /// Durable SQLite commit time.
    pub commit_us: u64,
    /// Full reservation call including preparation.
    pub total_us: u64,
}
fn micros(duration: Duration) -> u64 {
    duration.as_micros().try_into().unwrap_or(u64::MAX)
}
