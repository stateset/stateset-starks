# StateSet STARK

[![crates.io](https://img.shields.io/crates/v/ves-stark-prover.svg)](https://crates.io/crates/ves-stark-prover)
[![license](https://img.shields.io/crates/l/ves-stark-prover.svg)](LICENSE)

Verifiable commerce policies, signed approvals, and disclosed refund accounting.

**Version: [v0.9.0](https://github.com/stateset/stateset-starks/tree/v0.9.0)** · [Changelog](CHANGELOG.md) · [Commerce API](crates/ves-stark-commerce/README.md) · [CLI](crates/ves-stark-cli/README.md)

## Overview

StateSet STARK lets an independent verifier check transaction amount limits against
an authenticated business request. It uses [Winterfell](https://github.com/facebook/winterfell)
for STARK proofs and provides a local refund workflow with signed approvals,
checked balances, replay protection, and durable execution requests.

**Confidentiality is unavailable. Public proof bytes can reveal the amount and witness salt.**
Salted commitments do not make the proof transcript zero knowledge. Commerce APIs
reject confidential operations by default. Disclosed workflows require explicitly
named `_disclosed` APIs or `--allow-amount-disclosure` in the CLI. Legacy low-level
Rust APIs still provide integrity only; language bindings require explicit disclosed entry points. Read the
[security advisory](docs/SECURITY_ADVISORY_AMOUNT_DISCLOSURE.md) before using real data.

## What v0.9.0 provides

| Capability | What is checked |
|---|---|
| Order, payment, refund, and payout caps | Amount <= cap, bound to operation, reference, currency/scale, tenant/store, event, and sequence |
| Signed approvals | Ed25519 signature, trusted key scope, policy revision, nonce, expiry, and revocation |
| Refund accounting | Exact public integer arithmetic, capture continuity, remaining balance, and state version |
| Durable refund ledger | Atomic balance reservation, event/nonce replay protection, and an execution outbox in SQLite |
| Batch payload verification | Each expected V2 event proof, ordered inputs, and reconstructed Merkle/state roots |

Refund arithmetic is checked natively; it is not a private state-transition AIR.
Batch payload verification retains all individual proofs plus the aggregate proof;
it does not compress them. Aggregate-only verification reports
`payload_binding_verified = false`.

Batch APIs include [payload-bound chains from trusted checkpoints](docs/BATCH_CHAINS.md),
with fixed scope/policy, whole-chain admission limits, and checked integer conversion.

This is useful for piloting independently verifiable amount policies and refund
reservations. It still trusts capture ingestion, approval-key configuration, and
local ledger integrity. It does not execute payments or establish customer demand.
When signed records already meet the trust requirements, the signed-record baseline
may be sufficient without the added proof cost.

## Quick start

Requires Rust `1.90.0`, pinned in `rust-toolchain.toml`. Use the tagged source;
package-registry publication is a separate step.

```bash
git clone --branch v0.9.0 https://github.com/stateset/stateset-starks.git
cd stateset-starks

# Prove and verify one disclosed refund cap.
cargo run -p ves-stark-commerce --example refund_cap

# Run ten synthetic refunds with signatures, replay checks, and restart recovery.
# Choose a fresh database path for each run.
cargo run -p ves-stark-commerce --features ledger --example refund_pilot -- /tmp/new-refund-pilot.db

# Inspect the commerce CLI commands.
cargo run -p ves-stark-cli -- commerce --help
```

The pilot simulates provider completion. The [refund pilot guide](docs/REFUND_PILOT.md)
contains the complete CLI flow: import a trusted capture, prepare and sign an
approval, reserve the refund, read pending executions, and record provider confirmation.
A real worker must send the same idempotency key on every provider retry.

For a Rust application, pin the commerce crate to this tag:

```toml
[dependencies]
ves-stark-commerce = { git = "https://github.com/stateset/stateset-starks.git", tag = "v0.9.0", features = ["ledger"] }
```

See the [commerce API](crates/ves-stark-commerce/README.md) for cap verification and
trusted approval handling, and the [sequencer client](crates/ves-stark-client/README.md)
for VES submission. File/stdin amount input avoids putting amounts in command-line
arguments; it does not make the resulting proof confidential.

## Supported policies

| Policy | Description |
|---|---|
| `aml.threshold` | Proves amount < threshold (strict) |
| `order_total.cap` | Proves amount <= cap (inclusive) |
| `agent.authorization.v1` | Proves amount <= maxTotal for a delegated commerce intent hash |
| `agent.budget.v1` | Proves a supplied total <= budgetLimit; history and addition are not proven |

## Measured local pilot

The [recorded rehearsal](docs/REFUND_PILOT.md#recorded-optimized-rehearsal-2026-09-05)
used ten sequential synthetic refunds with an optimized bench build on a busy,
shared development host. These are diagnostic observations, not production SLOs.
With ten samples, nearest-rank p95 is the largest observed sample.

| Measurement | Observed result |
|---|---:|
| Proof generation p95 | 51.426 ms |
| Proof-path verification p95 | 7.409 ms |
| Signed-record baseline verification p95 | 0.411 ms |
| Proof size | 58,688–63,500 bytes |
| Ledger reservation latency range | 17.008–4,227.885 ms |

The signed baseline checks the same disclosed accounting, scope, predecessor, and
payload commitment without STARK verification. Reservation includes verification
and durable database work; the slow writes need investigation on representative
infrastructure. [Raw measurements](docs/benchmarks/refund-pilot-2026-09-05.json)
are included for reproduction.

## Architecture

```
stateset-stark/
├── crates/
│   ├── ves-stark-primitives/   # Field arithmetic, Rescue hash, public inputs
│   ├── ves-stark-air/          # AIR constraint definitions (157 constraints)
│   ├── ves-stark-prover/       # Proof generation
│   ├── ves-stark-verifier/     # Proof verification
│   ├── ves-stark-batch/        # Batch proofs for aggregate state transitions
│   ├── ves-stark-client/       # Sequencer/Set Chain HTTP client
│   ├── ves-stark-commerce/     # Commerce caps, signed approvals, refund ledger
│   ├── ves-stark-cli/          # CLI tool (binary: ves-stark)
│   ├── ves-stark-wasm/         # WebAssembly bindings
│   ├── ves-stark-nodejs/       # Node.js bindings (@stateset/ves-stark)
│   ├── ves-stark-python/       # Python bindings (ves_stark)
│   └── ves-stark-zig/          # C FFI / Zig bindings
└── tests/                       # Integration tests
```

This checkout uses workspace version 0.9.0. New commerce APIs described here require this checkout; publication to a package registry is a separate release step.

## Public Inputs Format

Canonical public inputs (RFC 8785 JCS canonicalized):

```json
{
  "eventId": "uuid",
  "tenantId": "uuid",
  "storeId": "uuid",
  "sequenceNumber": 123,
  "payloadKind": 1,
  "payloadPlainHash": "hex64",
  "payloadCipherHash": "hex64",
  "eventSigningHash": "hex64",
  "policyId": "aml.threshold",
  "policyParams": {"threshold": 10000},
  "policyHash": "hex64"
}
```

`witnessCommitment` is optional in the public inputs format. The sequencer integration submits it
alongside the proof instead of embedding it in canonical public inputs.

## Witness Binding

The AIR proves an amount policy against a Rescue witness commitment. The amount is
a witness input, but the transcript can disclose it. Verification does not prove
that a source order or capture is truthful, or that an encrypted payload was decrypted.

- **V2 payload binding:** binds the proven amount commitment to the expected payload
  hash and canonical business context. The verifier must obtain that expectation
  through an independently trusted channel.
- **Legacy bindings and authorization receipts:** protocol artifacts can bind
  payload-derived amounts and delegated intents. They do not provide confidentiality.
- **Replay protection:** standalone proof verification does not consume an event.
  The refund ledger atomically consumes approved events/nonces with its balance update.

See the [binding design](docs/AMOUNT_BINDING_DESIGN.md) and
[threat model](docs/THREAT_MODEL.md) for the trust boundaries.

## Cryptographic Details

| Parameter | Value |
|-----------|-------|
| Field | Goldilocks (64-bit prime: p = 2^64 - 2^32 + 1) |
| Hash | Rescue-Prime (Rescue-XLIX; 7 rounds, state width 12, rate 8, capacity 4) |
| S-box | x^7 (forward), x^{alpha_inv} (backward) |
| MDS | 12x12 circulant matrix |
| Trace | 248 columns x 16 rows |
| Constraints | 157 transition + 76 boundary |
| Commitment | salted Rescue: `H(amount_lo, amount_hi, salt0..3, 0, 0)`, 128-bit salt from the honest prover; disclosed refunds use zero salt |
| FRI queries | 24 (4 bits/query) |
| Grinding | 16-bit proof-of-work |
| Blowup | 16x |
| Extension | Quadratic (default), Cubic (`secure`) — required: the bare 64-bit base field caps soundness near 40 bits |
| Security | 104 bits (default), 128 bits (`secure`), 80 bits (`fast`, dev only) — `min(query bound, algebraic bound, hash bound)`, see below |

These are conjectured soundness estimates, not confidentiality guarantees or an
independent audit. Ed25519 approvals use classical signatures, so the complete
approval protocol does not claim post-quantum security.

## Proof Options

```rust
use ves_stark_air::ProofOptions;

let default = ProofOptions::default();  // 104-bit, quadratic extension
let fast    = ProofOptions::fast();     //  80-bit — development and testing only
let secure  = ProofOptions::secure();   // 128-bit, cubic extension; capped by the hash

// Shorter traces improve the algebraic bound; pass the real length when you know it.
let bits = default.conjectured_security_level(1 << 12).unwrap();
```

### v0.9.0 compatibility changes

Commerce V2 encodes every `u64` as a canonical decimal string, including amounts,
sequences, and versions. Hash/signature domains are versioned separately from the
unchanged STARK AIR. Existing V1 ledger files require the explicit
`commerce ledger-migrate-v1` command; stop workers and back up the database first.
Unconsumed V1 approvals must be regenerated and signed. Historical consumed
approvals and provider idempotency keys are preserved.

Node.js, Python, WASM, and C proof operations now require explicitly named
`*Disclosed` / `*_disclosed` APIs. Older names reject confidentiality requests.
The Rust verification builder is strict by default; `.diagnostic()` explicitly
opts into invalid diagnostic results. See [migration and recovery](docs/COMMERCE_V2.md).

### How the security number is computed

Conjectured soundness is the **minimum** of three independent bounds, not their sum:
The Blake3-256 collision-resistance bound caps the overall estimate at 128 bits;
the query and algebraic calculations below are component bounds.

| Bound | Formula | Default preset |
|---|---|---|
| Query | `num_queries × log2(blowup) + grinding` | 24 × 4 + 16 = **112** |
| Algebraic | `log2(\|F_ext\|) − log2(max_degree × trace_len)` | 128 − 24 = **104** |
| Hash collision resistance | Blake3-256 | **128** |
| Reported | `min(...)` | **104** |

The algebraic bound is why every preset uses a field extension. Goldilocks is a
64-bit field, so over the bare base field that bound is roughly `64 − 24 = 40`
bits for a 2^20 trace — and no number of FRI queries can raise it. An extension
field is not a small additive bonus; it is what lifts that ceiling, by ~64 bits
per degree.

## Building

Requires Rust `1.90.0` (pinned in `rust-toolchain.toml`).

```bash
cargo build --release
```

Language bindings:

```bash
cargo build -p ves-stark-wasm --target wasm32-unknown-unknown --release  # WebAssembly
cd crates/ves-stark-nodejs && npm run build                               # Node.js
cd crates/ves-stark-python && maturin develop --release                   # Python
```

## Testing

```bash
cargo test --workspace --all-features          # full suite (matches CI)
```

Release validation for v0.9.0 recorded **659 passed, 0 failed, and 8 ignored**
across the versioned workspace. Clippy with warnings denied, formatting checks,
and package-version consistency checks passed.
The privacy regression test intentionally demonstrates disclosure and checks rejection
of confidential requests; its passing result does not mean privacy is repaired.

### Fuzzing

Fuzz harnesses (libFuzzer, run with [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)) live in
`fuzz/` and cover the untrusted-input surfaces, including the Rescue hash, public-input parsing,
proof deserialization, and batch-proof JSON deserialization + verification:

```bash
cargo +nightly fuzz run fuzz_batch_proof       # e.g. the batch verifier path
```

## Benchmarking

```bash
cargo bench --bench stark_bench
```

## Remaining rollout work

A real rollout requires an authenticated capture feed, an idempotent payment-provider
integration, timeout/retry reconciliation, and a policy for permanent refund failures.
Key rotation, recovery, monitoring, representative load testing, and independent
security review also remain open. Confidential use additionally requires a reviewed
zero-knowledge construction and versioned verifier enforcement. See the
[pilot acceptance gates](docs/REFUND_PILOT.md#acceptance-and-remaining-release-gates).

## Documentation

- [Amount disclosure advisory](docs/SECURITY_ADVISORY_AMOUNT_DISCLOSURE.md)
- [Refund pilot, CLI walkthrough, and benchmarks](docs/REFUND_PILOT.md)
- [Commerce API](crates/ves-stark-commerce/README.md)
- [Soundness notes](docs/SOUNDNESS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Verification matrix](docs/VERIFICATION.md)
- [Rescue constants](docs/RESCUE_CONSTANTS.md)

## License

MIT

## References

- [VES Specification](../stateset-sequencer/docs/VES.md)
- [Winterfell STARK Library](https://github.com/facebook/winterfell)
- [Rescue-Prime Paper](https://eprint.iacr.org/2020/1143)
