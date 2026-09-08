//! Explicit V1 -> V2 migration. Never invoked by normal ledger open.
use super::*;

impl RefundLedger {
    /// Upgrade a trusted V1 database in one transaction. Archive original capture
    /// commitments/JSON and execution JSON, preserve consumed events/nonces and
    /// historical signed evidence byte-for-byte, and keep provider idempotency keys.
    /// Unconsumed V1 approvals must be regenerated and signed under V2 afterwards.
    /// Stop workers and back up the database before calling this administrative API.
    pub fn migrate_v1(path: impl AsRef<Path>) -> Result<(), LedgerError> {
        let mut connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app: i64 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if app != 0x53535246 || version != 1 {
            return Err(LedgerError::UnsupportedSchema);
        }
        tx.execute_batch("CREATE TABLE refund_migrations (
            tenant TEXT NOT NULL,store TEXT NOT NULL,capture TEXT NOT NULL,
            old_commitment TEXT NOT NULL,old_state_json TEXT NOT NULL,new_commitment TEXT NOT NULL,
            PRIMARY KEY(tenant,store,capture));
            CREATE TABLE refund_migration_outbox (idempotency_key TEXT PRIMARY KEY,old_execution_json TEXT NOT NULL);
            ALTER TABLE refund_consumptions ADD COLUMN kind TEXT NOT NULL DEFAULT 'legacy_refund';
            ALTER TABLE refund_outbox ADD COLUMN status TEXT NOT NULL DEFAULT 'pending';
            ALTER TABLE refund_outbox ADD COLUMN lease_token TEXT;
            ALTER TABLE refund_outbox ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE refund_outbox ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE refund_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE refund_outbox ADD COLUMN last_error TEXT;
            ALTER TABLE refund_outbox ADD COLUMN failure_reference TEXT;")?;
        let captures: Vec<(String, String, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT tenant,store,capture,commitment,state_json FROM refund_captures",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        for (tenant, store, capture, old_hash, old_json) in captures {
            let mut value: serde_json::Value = serde_json::from_str(&old_json)?;
            let old_bytes = serde_jcs::to_vec(&value)?;
            if Hash256::sha256_with_domain(b"STATESET_REFUND_STATE_V1", &old_bytes).to_hex()
                != old_hash
            {
                return Err(LedgerError::StaleState);
            }
            for key in ["captured", "refunded", "version"] {
                convert_integer(&mut value, key)?;
            }
            let state: RefundState = serde_json::from_value(value)?;
            if state.tenant_id.to_string() != tenant
                || state.store_id.to_string() != store
                || state.capture_id != capture
            {
                return Err(LedgerError::StaleState);
            }
            let new_hash = state.commitment()?;
            tx.execute(
                "INSERT INTO refund_migrations VALUES (?1,?2,?3,?4,?5,?6)",
                params![tenant, store, capture, old_hash, old_json, new_hash],
            )?;
            tx.execute("UPDATE refund_captures SET commitment=?4,state_json=?5 WHERE tenant=?1 AND store=?2 AND capture=?3",
                params![tenant,store,capture,new_hash,serde_json::to_string(&state)?])?;
        }
        let executions: Vec<(String, String)> = {
            let mut stmt =
                tx.prepare("SELECT idempotency_key,execution_json FROM refund_outbox")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        for (key, old_json) in executions {
            let mut value: serde_json::Value = serde_json::from_str(&old_json)?;
            convert_integer(&mut value, "amount")?;
            let execution: RefundExecution = serde_json::from_value(value)?;
            if execution.idempotency_key != key {
                return Err(LedgerError::InvalidOutbox);
            }
            tx.execute(
                "INSERT INTO refund_migration_outbox VALUES (?1,?2)",
                params![key, old_json],
            )?;
            tx.execute("UPDATE refund_outbox SET execution_json=?2,status=CASE WHEN provider_reference IS NULL THEN 'pending' ELSE 'succeeded' END WHERE idempotency_key=?1",
                params![key,serde_json::to_string(&execution)?])?;
        }
        tx.execute_batch(
            "CREATE INDEX refund_outbox_ready ON refund_outbox(next_attempt_at,lease_until)
            WHERE status IN ('pending','in_flight'); PRAGMA user_version=2;",
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn convert_integer(value: &mut serde_json::Value, key: &str) -> Result<(), LedgerError> {
    let number = value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or(LedgerError::UnsupportedSchema)?;
    value[key] = serde_json::Value::String(number.to_string());
    Ok(())
}
