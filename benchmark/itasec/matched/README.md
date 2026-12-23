# R1 evaluation of arithmetic and Boolean validation
[LaTeX insert](comparison.tex)

[Measured results](results.md) · [Summary CSV](summary.csv) · [Exact inputs](inputs.csv)

## Scope and fairness

The comparison uses identical ordered reports, validity rules, task outputs,
one host, one evaluator thread per run, public-key encryption, fresh ciphertexts,
and separate client, evaluator and collector wall clocks. There are four
independently encrypted reports per batch. Count has one binary coordinate,
Sum has four bits (maximum 15), SumVec has two such components (eight bits),
and Histogram has four buckets. Little-endian weights are 1, 2, 4 and 8.
A failed check suppresses the entire report. Histogram requires both bitness
and exactly one selected bucket.

Three mixed batches per task contain two valid and two invalid reports.
The first invalid report has a 2 in the final coordinate. The second has a 3
in its first coordinate, except for Histogram, which uses two-hot, empty
and two-hot encodings across the three trials. The fourth batch is all valid.
It exercises carries and is kept out of mixed timing statistics. Inputs are
fixed across implementations and vary across trials. Results are descriptive,
with sample standard deviations across three inputs. Individual inputs are
small, and this experiment does not establish asymptotic or deployment rankings.

The [fixture generator](common.h) defines inputs for both C++ implementations.
The BFV code reads the same rows from [fixtures.cpp](fixtures.cpp). Each
backend compares decrypted flags and results against cleartext after timing.
The [audit](analyse.py) independently decodes inputs and checks every method
and trial. Arithmetic implementations also require every non-output slot to
decrypt to zero. Test-only decryption of flags must never be enabled in a
deployment. The benchmark simulates key roles in one process per backend.

## Cryptographic configurations

- [BGV](arithmetic.cpp), OpenFHE 1.4.2 BGVRNS. HEStd_128_classic,
  FLEXIBLEAUTOEXT, HYBRID, five large digits, requested depth 29, ring
  dimension 65536, 1303-bit initial Q, p = 786433. The zero indicator is
  1 − (e³)^(2^18). OpenFHE manages the levels. This replaces the earlier
  unsuccessful SEAL experiment that reused a BFV schedule. This is a new
  direct-predicate implementation, separate from the repository's BGV-FLP
  protocol. The failure of the original parameter choice is not a timing sample.
- [BFV](bfv.py), Microsoft SEAL via seal-python 4.4.0, tc128 BFVDefault,
  ring dimension 32768, p = 65537. The existing [packed circuit](../scale/packed.py)
  computes 1 − e^(2^16), relinearising each square and dropping a modulus
  prime after every second square. An optional test hook retains ciphertexts
  for checking flags after timing.
- Both arithmetic schemes isolate assigned slot blocks with plaintext masks,
  add them, and process all four reports in SIMD. Rotations use steps
  1, 2, 4, 8, 16, −1, −2 and −4. Deterministic validation combines individual
  zero tests by a product tree. Randomised validation runs two fresh
  independent uniform field combinations per report after inputs are fixed,
  including the histogram sum residual. The ideal false acceptance bound
  per fixed invalid report is p^−2. This gives approximately 32 bits for BFV
  and 39 bits for BGV. Equal repetition counts do not give equal statistical
  soundness. Setup and parameter selection are not claimed optimal.
- [Boolean](boolean.cpp), OpenFHE 1.4.2 BinFHE STD128, GINX public-key
  bootstrapping, LARGE_DIM client ciphertexts, server key switching, discrete
  message modulus 4. Following the Boolean benchmark design, AND(x,0) flags
  discrete messages 2 and 3. OR(x,0) normalises the accepted bit. Histogram
  maintains an encrypted seen bit and rejects duplicate or absent selections.
  A balanced tree of full adders sums masked binary words with two extra
  output bits for four reports. This produces the actual weighted sums,
  without releasing bit frequencies. Boolean inputs range over 0–3.
  The arithmetic field is larger. The comparison covers common discrete
  test inputs only and establishes no security against malformed ciphertexts.

## Measurement boundaries

The shared Linux host reported Intel Xeon Platinum 8573C, a two-CPU quota
and an 8 GiB limit. OMP_NUM_THREADS=1. The three timed backends run in
sequence. C++ uses g++ 14.2.0, C++17, −O2, OpenMP and MATHBACKEND=4.
BFV uses CPython with native SEAL operations. Interpreted orchestration,
library implementations and execution order can affect results. Nominal
128-bit library profiles are not a proof of equivalent end-to-end security.

Each scheme generates its context and keys once. Boolean setup also includes
encrypted constants. Arithmetic variants reuse the same fresh reports within
a trial and alternate evaluation order. Client timing begins at slot placement
or encryption of the prepared bits. Evaluator timing includes switching,
packing, rotations, validation, masking, decoding and addition as applicable.
Collector timing covers decryption and unpacking of the aggregate. Timers
exclude serialization, diagnostics, setup, network and persistent storage.
Setup values are repeated in rows and must not be summed. Timing units
are seconds per four-report batch. Local time adds the three stages.

Byte counts are serialized sizes without transport, keys or metadata. Each
arithmetic report or result is one ciphertext. SEAL uses uncompressed
serialization. OpenFHE uses binary serialization. Boolean sizes include
vector framing. The ops column counts arithmetic rotations or bootstrapped
binary gates, which are different units. Raw logs are [BGV](bgv.csv),
[BFV](bfv.csv) and [Boolean](boolean.csv).

## Reproduce

From this directory use Python 3.12 with the [existing requirements](../requirements.txt)
and an OpenFHE 1.4.2 installation. Set OF to its install prefix.

```sh
export OF=/path/to/openfhe-install
python -m pip install -r ../requirements.txt
./run.sh rerun
```

The output directory must be new. For a standard-library-only audit run
`python analyse.py` to regenerate the archived results and summary.
