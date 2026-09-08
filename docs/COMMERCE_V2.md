# Commerce V2 migration and refund recovery

These changes ship in v0.9.0. The STARK AIR and low-level VES public-input
format are unchanged. Commerce JSON, commerce hash/signature domains, and the
SQLite ledger schema move to version 2.

## Exact integer encoding

Every commerce protocol `u64` is a canonical decimal JSON **string**: amounts, caps,
sequence numbers, balances, versions, validity times and policy revisions. Zero
is `"0"`; signs, whitespace, leading zeroes, exponents, floats, and numeric JSON
values are rejected. Small discriminators such as `decimalPlaces` remain numbers.
Unsigned performance diagnostics also retain numeric timing fields.
`CommerceProof.publicInputs.sequenceNumber` and `policyParams.cap` also use strings
on the commerce wire; they are converted to the unchanged native VES inputs before
STARK verification. Rust APIs still accept `u64` values.

```json
{"sequenceNumber":"9007199254740993","cap":"18446744073709551615"}
```

The encoding revision is identified by the string-valued integer fields and these
V2 domain separators: `STATESET_COMMERCE_CAP_V2`, `STATESET_REFUND_STATE_V2`,
`STATESET_REFUND_TRANSITION_V2`, `STATESET_COMMERCE_SIGNED_APPROVAL_V2`.
The golden fixture carries `wireVersion: 2`. A digest is SHA-256 of the UTF-8 domain
bytes followed directly by RFC 8785 canonical JSON bytes. No separator is inserted.
Signatures are Ed25519 over the signed-approval digest.

Run `node scripts/check-commerce-wire.cjs` to independently reproduce Rust's
commitments and verify an approval signature with full-width integers. Regenerate
the fixture with `cargo run -p ves-stark-commerce --example wire_vectors` only when
an intentional protocol revision requires new vectors.

## Existing databases

Normal `RefundLedger::open` refuses V1 databases. For a trusted existing ledger:

1. Stop workers and take a SQLite-consistent backup (including WAL state).
2. Run `ves-stark commerce ledger-migrate-v1 --ledger /path/to/ledger.db`.
3. Upgrade authority configuration and request JSON to decimal strings.
4. Regenerate **unconsumed** proofs and approvals under V2. Resume upgraded workers.

Migration checks the old capture commitments before changing anything. One SQLite
transaction updates live state commitments, archives the exact old state JSON and
commitments in `refund_migrations`, and archives execution JSON in
`refund_migration_outbox`. Consumed events/nonces, original signed approvals/proofs,
and provider idempotency keys survive unchanged. Historical consumption rows are
marked `legacy_refund`; use a V1 reader to audit their original signatures.
Archived execution successor hashes remain V1 historical references. Any failure
rolls back both schema and data changes. Migration cannot be silently repeated.

## Worker leases and retries

`refund-pending` is an inspection API. Workers should use:

```sh
ves-stark commerce refund-claim --ledger ledger.db --lease-seconds 60 --limit 10
ves-stark commerce refund-retry --ledger ledger.db --idempotency-key KEY \
  --lease-token TOKEN --retry-after-seconds 30 --reason 'provider response unknown'
ves-stark commerce refund-complete --ledger ledger.db --idempotency-key KEY \
  --lease-token TOKEN --provider-reference PROVIDER_REF
```

Claims contain immutable `execution`, `leaseToken`, `leaseUntil`, and `attempts`.
The lease token is local fencing information, not the provider idempotency key.
Use `execution.idempotencyKey` on **every** provider attempt. Expired leases can
be reclaimed; obsolete workers cannot complete, retry or fail a replaced claim.
Exactly repeated completion is idempotent. Legacy completion without a token is
limited to unclaimed pending requests or already completed identical references.
A local lease does not cancel an in-flight provider operation; provider-side
idempotency and reconciliation remain necessary.

A transient error or timeout leaves funds reserved and schedules another attempt.
Choose backoff in the worker. Due later requests can proceed while an earlier
request waits for its retry time. Lease durations are bounded to one hour; database
schedule times must fit signed 64-bit Unix seconds.

## Definitive failure and signed compensation

Record a failure only after an authenticated provider response or reconciliation
establishes that the refund definitively did not execute:

```sh
ves-stark commerce refund-fail --ledger ledger.db --idempotency-key KEY \
  --lease-token TOKEN --definitive-failure-reference PROVIDER_FAILURE_REF
ves-stark commerce refund-compensation-prepare --ledger ledger.db \
  --idempotency-key KEY --event-id NEW_UUID --sequence-number 43 --output-dir recovery
# Sign recovery/approval.json using the existing commerce sign-approval command.
ves-stark commerce refund-compensation-apply --allow-amount-disclosure \
  --ledger ledger.db --compensation recovery/compensation.json \
  --approval recovery/signed-approval.json --authority authority.json
```

Failure stops retries but does not release money. Compensation has its own
`STATESET_REFUND_COMPENSATION_V2` domain and a fresh signed event/nonce. It subtracts
exactly the original execution amount from the **current** reserved balance,
advances its version, and preserves later refund reservations. Applying it checks
signature, authority scope/revocation/expiry, original execution and failure
reference, replay status and the current predecessor in one atomic state update.
A stale predecessor requires a newly prepared and signed compensation. A completed
or compensated execution cannot be compensated again or retried.

## Verification and disclosure APIs

`ComplianceVerification::new(...).witness_only().verify()` returns an immutable
`VerifiedCompliance`. `.run()` is now strict by default; `.diagnostic().run()`
explicitly retains `Ok(valid=false)` diagnostics. Legacy free functions retain
existing diagnostic behavior. Use `BatchVerifier::verify_strict` for
`VerifiedAggregate`, and `verify_payload_bound_batch` for `VerifiedPayloadBatch`;
the latter requires all independent V2 proofs and authenticated event expectations.
Neither type is deserializable or constructible from caller-provided diagnostics.

Node.js/WASM use `proveDisclosed`, `verifyHexDisclosed`, etc. Python uses
`prove_disclosed`, `verify_disclosed`, etc. C keeps original ABI symbols as
rejecting defaults and adds matching `_disclosed` symbols. Zig uses explicit
`*Disclosed` entry points. The old Node/Python/WASM/C functions reject requests
because confidentiality remains unsupported. Raw Rust compatibility APIs remain
integrity-only; prefer commerce or explicitly privacy-aware Rust APIs.

No new zero-knowledge construction is introduced. Adopting one requires an
independently reviewed transcript-masking construction, adversarial witness
recovery tests, parameter analysis, and a versioned proof migration.

## Optional compact proof transport

Commerce V2 requests, approvals and signature domains are unchanged. An optional
JSON envelope replaces decimal proof-byte arrays with standard padded base64:

```json
{
  "format": "stateset-commerce-proof",
  "version": 1,
  "proof": {
    "proofBytesBase64": "...",
    "publicInputs": {"sequenceNumber": "...", "policyParams": {"cap": "..."}}
  }
}
```

This example omits required public-input fields. Refund envelopes use
`"format":"stateset-refund-proof"`, the same version and proof object, and a
`transition` object with the existing Commerce V2 encoding. Transport version 1
is distinct from Commerce wire version 2 and the underlying proof version.

Generate either type with `commerce prove --proof-format compact` or
`commerce refund-prove --proof-format compact`, together with the existing
required arguments and disclosure acknowledgment. Both still write `proof.json`.
`commerce verify` and `commerce refund-apply` accept either format automatically;
`--proof -` reads either format from stdin. The default output remains legacy JSON.

Rust callers use `CommerceProof::to_compact_json` / `RefundProof::to_compact_json`
and the corresponding `::from_json(&bytes)` decoders. Ordinary serde encoding
continues to use the existing Commerce V2 byte arrays. No database migration or
new approval signature is needed to change transport; the ledger continues storing
its original audit JSON representation.

Decoders reject unknown formats/versions, malformed or noncanonical base64,
unknown envelope fields, duplicate envelope/proof fields, and oversized documents
or decoded proofs. Limits are 10 MiB of decoded proof bytes; compact documents
allow `4 * ceil(10 MiB / 3) + 16 KiB` bytes, while legacy JSON retains its existing
`8 * 10 MiB + 16 KiB` document allowance. Bound network reads before buffering;
the library's slice decoder can only limit data already provided to it.

Decoding is not verification. Continue verifying against an independently trusted
approval and, for refunds, trusted ledger state. Changing the encoding provides
no confidentiality: the current transcript can still disclose witness data.
See [performance measurements](PERFORMANCE.md) for the measured transport savings.
