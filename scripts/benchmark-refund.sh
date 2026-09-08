#!/usr/bin/env bash
# Compare STARK verification and signed-record verification in the same binary.
set -euo pipefail
profile="${1:-release}"
samples="${2:-100}"
output="${3:?usage: benchmark-refund.sh release|bench|dev SAMPLES NEW_OUTPUT_DIRECTORY}"
case "$profile" in release|bench|dev) ;; *) echo 'invalid profile' >&2; exit 2;; esac
if [[ ! "$samples" =~ ^[0-9]+$ ]] || (( samples < 1 || samples > 1000 )); then
  echo 'samples must be 1..1000' >&2; exit 2
fi
mkdir "$output"
git rev-parse HEAD > "$output/revision.txt"
git diff --stat > "$output/working-tree.txt"
rustc --version > "$output/toolchain.txt"
uname -a > "$output/host.txt"
cargo run --locked --profile "$profile" -p ves-stark-commerce --features ledger \
  --example refund_pilot -- "$output/ledger.db" "$samples" > "$output/measurements.json"
