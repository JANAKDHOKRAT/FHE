#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cargo build --manifest-path ../Cargo.toml --release --locked
out=${1:-rerun}
mkdir "$out"
here=$PWD
binary=${CARGO_TARGET_DIR:-"$here/../target"}/release/measure
cd "$out"
python "$here/demo.py" >bfv.csv
"$binary" --healthcare >prio.csv 2>cells.csv
python "$here/report.py"
