#!/bin/bash
set -eu
inc=$OF/include/openfhe
g++ -std=c++17 -O2 -DMATHBACKEND=4 -fopenmp -I"$inc" -I"$inc/core" -I"$inc/pke" -I"$inc/binfhe" "$1.cpp" -L"$OF/lib" -lOPENFHEpke -lOPENFHEbinfhe -lOPENFHEcore -o "./$1"
