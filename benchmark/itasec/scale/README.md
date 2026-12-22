# Independent encrypted reports at batch sizes 8–128
[Follow-up study with 10,240 encrypted SumVec reports](sustained/results.md)

[Measured results](data/results.md) · [Summary CSV](data/summary.csv) · [Rust comparison](measure.rs) · [Local TCP experiment](tcp.py)

## What changes in this implementation

The original experiment validates one report at a time. Here the evaluator
performs one validation circuit per **batch**. Each client knows a unique
public position i ahead of encryption and places its d slots at offset i × d
in the first batching row. The evaluator masks every ciphertext to its
assigned block before adding it. This prevents one client from contributing
to another block through extra slots. Encryption randomness is independent
for each report. No party combines plaintext measurements before encryption.

At block starts, rotating reductions of width d see exactly that report.
A mask retains only these starts before the evaluator broadcasts decisions
inside blocks. For randomised checks, each active residual has its own fresh
coefficient in each of two repetitions after the batch is fixed. Histogram
includes its sum residual. The evaluator rotates by multiples of d to sum
reports, then decodes and projects to the authorised output slots. Every
decryption is checked in all 32,768 slots. **Only the experimental harness
decrypts multiple prefixes.** Production releases must prevent differencing.

The public position requires prior coordination and unique assignment.
The test assumes that assignment, authenticated key distribution and a common
task. It does not measure scheduling or implement admission, authenticated
transport, dropout recovery or malicious-ciphertext defences. A malicious
evaluator is outside the model. The collector must remain independent. Secret
keys and noise diagnostics must never be exposed to a deployed evaluator.

## Measurements

- Linux x86-64, Intel Xeon Platinum 8573C, cgroup limits of 2 CPU cores and
  8 GiB. CPython 3.12.14, seal-python 4.4.0, NumPy 2.3.5. BFV degree 32768,
  p = 65537, SEAL BFVDefault tc128, relinearisation after each product, one
  modulus drop per two of the sixteen Fermat squarings. Rotation steps are
  powers of two from 1 to 512 plus −1, −2 and −4. No bootstrapping.
- Count uses a bit. Sum uses bound 15. SumVec has two entries bounded by 15.
  Histogram has four buckets. For zero-based report i and pass r, set
  a = (7i+r) mod 16 and b = (3i+5r) mod 16. The four tasks use a mod 2, a,
  (a,b), and bucket a mod 4 respectively. No wraparound at tested sizes.
- [Worker A](data/left.csv) runs SumVec and Count. [Worker B](data/right.csv)
  runs Histogram and Sum concurrently on the same host. Each worker keeps one
  key set. Each of three passes encrypts 128 fresh reports per task. Sizes
  8, 16, 32, 64 and 128 are nested prefixes. Prefixes reuse packing and
  encryption work with cumulative timers. The complete validation, block
  reduction, output projection and decryption are performed anew at each size.
  Each prefix rotates the starting method by pass. No earlier prefix checks
  are included in a larger prefix's timings. The baseline uses the same
  packing and decoding and skips validation. Signed differences in summary.csv
  are paired evaluator times relative to this baseline.
- Three passes give descriptive sample standard deviations. Sizes are
  correlated. Two concurrent workers share CPU and memory bandwidth, and
  one finishes earlier. The first pass also overlapped a low-priority Cargo
  dependency check. Times include scheduling variation. The local BFV total
  is a sum of measured stage times without pipelining. Ingress and egress
  include serialisation and loading of actual uncompressed ciphertext bytes
  in memory. All time fields are seconds. Peak RSS is cumulative per process
  in KiB. Setup is recorded once per worker and repeated in its rows.
- A separate mixed pass (mixed=1) inserts 26 invalid reports among 128 for
  each task and runs both checks. Indices divisible by five have a final
  coordinate of 2, except Histogram indices divisible by ten are two-hot.
  These rows test correctness separately from the valid timing matrix. The
  tests do not estimate the theoretical false acceptance probability.
- [Prio3](data/prio.csv) uses the locked Rust prio 0.18.1-alpha.3 crate,
  release build, rustc 1.94.1. Both aggregators run serially in one process
  after the BFV workers exit. Chunk length is 2 for SumVec and Histogram.
  Each size is a fresh valid run using the same measurements. Includes
  sharding, proof verification by both parties, aggregation and unsharding.
  Upload counts one encoded public share and both input shares. Exchange
  counts the helper verifier share and the combined message. Output counts
  two aggregate shares. Nonces, protocol headers, transport and DAP are
  excluded from byte counts. These are implementation measurements with
  different concurrency and security models, not protocol-equivalent
  deployment timings. The Prio3 comparison uses no BFV preprocessing.
- [TCP](data/tcp.csv) uses three spawned/separate roles on loopback with
  4-byte length framing. A single client process simulates 128 contributors,
  generating fresh encryptions. The evaluator receives ciphertexts, masks
  and adds while the client continues sending. Only the collector process
  generates and holds the secret key. Evaluation and public keys are handed
  off through temporary files. Setup excludes collector context creation.
  The TCP trial uses deterministic SumVec with the mixed pattern for three
  passes. The collector verifies both sums from the original integer
  formula. The end-to-end clock includes the start signal and stops after
  decryption and unpacking. Stage timings overlap. No WAN, TLS or
  independently administered hosts are simulated.

## Reproduce

From this directory use Python 3.12 with the parent requirements, a recent
Rust toolchain and a writable temporary directory with several GiB free.
The benchmark is compute-intensive. The output directory must be new.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r ../requirements.txt
./run.sh rerun
```

To validate and regenerate the archived report with the Python standard
library alone, run `python report.py data`. A missing cell, duplicate row,
wrong payload size or failed TCP sum stops generation.

## Observed trade-off

![BFV latency across four tasks and five batch sizes](data/scaling.png)

With a 16-fold increase in reports, mean deterministic evaluator time grew
by 1.81–2.01 times. Packing amortises the validation circuit. Masking each
client upload and transferring it still scale with report count. At 128,
deterministic validation had the lower mean for Count, Sum and SumVec.
Histogram changed order between passes. Three measurements cannot establish
a consistent advantage there. The TCP trial overlaps client and evaluator
work and runs without a competing BFV benchmark worker. It should not be
compared directly to the sequential stage sums.

The plot can be regenerated with `python plot.py data` using matplotlib 3.10.8.
