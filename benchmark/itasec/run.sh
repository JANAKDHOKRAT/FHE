#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python bench.py SumVec Count > "$tmp/left" &
left=$!
python bench.py Histogram Sum > "$tmp/right" &
right=$!
status=0
wait "$left" || status=$?
wait "$right" || status=$?
if (( status )); then exit "$status"; fi
cat "$tmp/left" > "$tmp/raw.csv"
tail -n +2 "$tmp/right" >> "$tmp/raw.csv"
mv "$tmp/raw.csv" raw.csv
python summarize.py
