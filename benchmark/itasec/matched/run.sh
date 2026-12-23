#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${OF:?Set OF to the OpenFHE 1.4.2 install prefix}"
export LD_LIBRARY_PATH="$OF/lib:${LD_LIBRARY_PATH:-}"
export OMP_NUM_THREADS=1
out=${1:-rerun}
mkdir "$out"
bash build.sh arithmetic
bash build.sh boolean
g++ -std=c++17 -O2 fixtures.cpp -o fixtures
./fixtures > "$out/inputs.csv"
./arithmetic > "$out/bgv.csv" 2> "$out/context.txt"
./boolean > "$out/boolean.csv"
here=$PWD
(cd "$out" && python "$here/bfv.py")
python analyse.py "$out"
