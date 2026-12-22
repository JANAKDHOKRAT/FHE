#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=${1:-rerun}
mkdir "$out"
cargo build --release --locked
python packed.py SumVec Count > "$out/left.csv" &
first=$!
python packed.py Histogram Sum > "$out/right.csv" &
second=$!
status=0
wait "$first" || status=$?
wait "$second" || status=$?
if ((status)); then exit "$status"; fi
"${CARGO_TARGET_DIR:-target}"/release/measure > "$out/prio.csv"
python tcp.py > "$out/tcp.csv"
python report.py "$out"
