# Packed BFV validation for four Prio3-style tasks
[Matched BFV, BGV and Boolean comparison](matched/results.md)
See the [larger batch study](scale/README.md) for 8–128 reports, Prio3 comparisons and local TCP measurements.

This standalone experiment evaluates the complete arithmetic path from
encoding a bit vector through aggregate decryption. It uses Microsoft SEAL
via Python. It does not implement the DAP wire protocol or the Prio3 proof
system. It is separate from the repository's OpenFHE and BGV implementations.

Read [the manuscript supplement](revision.tex) and [the measured table](results.tex).
The source can be compiled with `pdflatex revision.tex`. For a paper revision,
place the trust discussion before the system model equations, the worked examples
before the validity predicates and the measurements in the evaluation section.
Update the abstract and conclusion to distinguish the new BFV experiment from
earlier sizing estimates and Boolean measurements.

## Reproduce

Use Linux x86-64, CPython 3.12 (measured with 3.12.14), and at least 4 GiB
of available memory for two workers. Run in a fresh checkout. The script
replaces raw.csv, summary.csv and results.tex on success.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
./run.sh
```

To recompute the statistics from the archived CSV without SEAL, run
`python summarize.py` with the standard library. Each summary row contains
means and sample standard deviations in seconds. Overhead is the paired
evaluator difference from the plain method. Local total adds client, evaluator
and collector times. It excludes setup and communication. Client timing starts
from a supplied bit vector. Do not count the reused client timings as separate
replicates. Each prefix is decrypted for offline correctness checks only.
**Never release these overlapping prefixes or diagnostic noise budgets in a
deployment.** Keys stay inside the test process. No secret keys are saved.

## Reading the experiment

- Each worker creates one independent key set and runs three passes. The first
  worker handles SumVec then Count, the second Histogram then Sum. Workers
  share a two-CPU quota. Task times include contention and warm-up effects.
- A report occupies slots 0 through d-1 of the first batching row. All other
  input slots are zero in these tests. The plain method skips all checks but
  performs the same output mapping and final slot mask. Sum uses weights
  (1, 2, 4, 8). SumVec outputs its two sums in slots 0 and 4.
- The second Count and Sum reports contain a 2. The second SumVec report
  has a valid first component and an invalid second component. Histogram
  tests a one-hot vector, a two-hot vector, an empty vector and a nonbinary
  vector with sum one. For batch size four the expected validated results
  are 2, 20, (25, 20) and (0, 0, 0, 1), respectively.
- Every prefix is compared against a separate integer reference across all
  slots. A random false acceptance will stop the run for inspection. This
  test does not estimate soundness. Parameters and sizes apply only to this
  experiment. The secret key and diagnostics must stay outside any real
  evaluator.
- SEAL's BFVDefault(32768) with tc128 fixes the ordered modulus chain.
  Galois keys support steps ±1, ±2 and ±4. Every reduction retains its
  answer in the first slot of the relevant block. The randomised method
  samples two fresh sets of coefficients with secrets.randbelow after
  encryption. A zero coefficient vector is handled by encrypting zero.
  Neither method bootstraps.

## Rotation counts per report

| Task | Plain | Deterministic | Randomised |
|---|---:|---:|---:|
| Count | 0 | 0 | 0 |
| Sum | 2 | 6 | 8 |
| SumVec | 2 | 8 | 11 |
| Histogram | 0 | 6 | 8 |

These are source-level counts. Deterministic validation combines the bit
flags using log2(d) rotations. Randomised validation sums the weighted
residuals twice. Both broadcast one flag with log2(d) rotations. Histogram
also sums the input once. Sum and SumVec use two rotations for decoding.
The full evaluator timers include all these operations.

Run `python -m unittest -v test_bench` for additional encrypted edge cases.
The tests use fixed coefficients to exercise specific branches. The timed
benchmark always samples fresh coefficients.
