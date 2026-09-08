# Refund performance measurements

Use `scripts/benchmark-refund.sh release 100 /tmp/new-refund-benchmark` to
measure proving, verification, the signed-record baseline, and durable reservation
in the same binary. The output directory must be new. It retains raw samples,
toolchain, host, base revision, working-tree change summary, and the SQLite ledger.
Choose `bench` for an optimized build without production release LTO, or `dev`
for diagnostic testing. Run representative concurrency and storage separately
before defining production targets.

## Recorded local run, 2026-09-08

[Raw measurements](benchmarks/refund-pilot-2026-09-08.json) contain 100 sequential
synthetic refunds using `scripts/benchmark-refund.sh bench 100 ...`. The build
used Rust 1.90.0 on x86_64 Linux 5.15, host `dom-xps-13-9310`, from base revision
`3a7536ff4e9c8a2a34ba7c331e015f6f9134a3e9` plus the unreleased V2 changes in this
working tree. This was a shared development host with other build/test activity.
It is not a controlled benchmark or a production release build.

| Measurement | Median | Nearest-rank p95 |
|---|---:|---:|
| Reservation verification | 1.119 ms | 3.701 ms |
| SQLite write-lock wait | 0.029 ms | 0.041 ms |
| Transaction body | 0.265 ms | 1.396 ms |
| Durable commit | 1.755 ms | 15.378 ms |
| Total reservation | 5.601 ms | 18.199 ms |

Standalone proof generation p95 was 38.345 ms, proof-path verification p95 was
6.574 ms, and signed-record verification p95 was 0.292 ms. Standalone and
reservation verification execute at different times and have different host
contention; their timings need not match. Component percentiles are not additive.
All 100 refunds completed locally, with 50,000 minor units refunded and zero
pending executions. Provider completion was simulated.

Durable commit dominated the measured reservation p95. JSON encoding of the
immutable proof, approval, successor state, and execution now happens before
acquiring the write lock. State comparison, replay checks, record writes, and
commit remain atomic with FULL synchronous durability. These observations do not
justify weakening durability or claiming a causal speedup from two busy-host runs.

Binary proofs ranged from 51,902 to 63,820 bytes; JSON proof records ranged from
161,092 to 199,370 bytes. Decimal byte arrays account for much of that expansion.
The optional compact envelope described below addresses transport overhead.
Persisted ledger audit records retain the existing JSON format.

Before capacity planning, measure concurrent claims/refunds, filesystem sync
latency, WAL/checkpoint behavior, database growth, proof transport, and actual
provider latency on deployment hardware. Compare the same workload against the
signed-record baseline and establish the operational benefit that warrants STARK
cost. This run establishes neither customer demand nor a throughput/SLO guarantee.

## Compact transport comparison, 2026-09-08

The [follow-up raw samples](benchmarks/refund-compact-2026-09-08.json) compare both
encodings for each of 100 actual refund proofs in the same optimized `bench`
binary, on the same host and toolchain described above, with the compact transport
changes added to the working tree. The pilot decodes both documents, checks exact
proof-byte equality, and verifies the compact-decoded proof against its original
signed approval and predecessor state.

| Measurement | Legacy JSON median | Compact JSON median |
|---|---:|---:|
| Document bytes | 190,387.5 | 83,018 |
| Encode time | 0.666 ms | 0.185 ms |
| Decode time | 5.146 ms | 0.164 ms |

Across all samples, total document bytes decreased **56.4%**. Compact sizes ranged
from 73,871 to 86,604 bytes; legacy sizes ranged from 167,623 to 199,700 bytes.
The underlying proof bytes and verification requirements are identical. Timings
include the library's bounded format dispatch. The run always encodes and decodes
legacy first, so cache/order effects and shared-host contention limit timing
comparisons. Size savings follow directly from the actual encoded documents.

Run the same `scripts/benchmark-refund.sh` command to collect the new `transport`
measurements. Use `--proof-format compact` on the cap/refund prove CLI commands
to opt in; verifiers recognize both transports. See the
[transport contract](COMMERCE_V2.md#optional-compact-proof-transport) for versions,
limits, and API details.
