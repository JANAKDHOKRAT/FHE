# Sustained BFV and Prio3 SumVec trials

[Results](results.md) · [BFV measurements](bfv.csv) · [Prio3 measurements](prio.csv)

We use ten sequential batches of 1,024 reports as a capacity probe. The
minute-long delivery window in the results is an illustrative target.
There is no specified production traffic trace or service-level objective.
This is a closed-loop test. The next batch starts only after the current
one has been decrypted and checked. It cannot measure queue growth,
tail latency under concurrent arrivals or multi-hour reliability.

## Why validity matters in both designs

Prio3 is a verifiable distributed aggregation function. A client produces
secret shares and proof material. In [the Rust benchmark](../measure.rs)
both aggregators call `verify_init`, combine verifier shares and call
`verify_next`. Only a successful completion contributes an output share.
The pinned [prio SumVec implementation](https://docs.rs/crate/prio/0.18.1-alpha.3/source/src/flp/types.rs)
uses `parallel_sum_range_checks` in its validity function. The client
encoding routine and the verifier's check serve different purposes.
The timed Prio3 inputs are valid and exercise verification. This benchmark
does not measure Prio3's response time for invalid reports.

BFV provides encrypted computation. The application adds a validity circuit.
The deterministic implementation checks the eight encoded bits, broadcasts
an encrypted decision across the report, and multiplies the report by it.
An invalid component suppresses both components. The evaluator can compute
the sum without seeing the decision for each report. A Prio3 verifier
ordinarily learns whether a report was accepted. The BFV approach requires
a protocol-following evaluator and an independent collector that receives
only authorised aggregates. Neither design certifies truthful measurements,
prevents multiple identities, or supplies a safe release policy by itself.

## Workload and boundaries

- Linux x86-64 on a shared Xeon Platinum 8573C host with two CPUs of quota
  and an 8 GiB cgroup memory bound. Same library versions and BFV parameters
  as the [earlier study](../README.md). BFV consumes 8,192 active slots.
  Rotation steps now extend to 4,096. The maximum legal component sum is
  1,024 × 15 = 15,360, below the signed decoding limit. Batches have
  separate outputs and are never summed across the stream in the field.
- Each batch uses the same keys but fresh independent public-key
  encryptions. The client knows its block index. As in the previous trial,
  index assignment, membership authentication, secure transport and key
  distribution over a real network are outside the measurement.
- For report i in zero-based batch r, the two values are (7i+r) mod 16
  and (3i+5r) mod 16. Odd BFV batches set the final encoded coordinate to
  2 for i divisible by 5. Each mixed batch has 205 invalid reports. The
  remaining 819 reports should contribute normally. Expected sums come
  from integer arithmetic independent of the encrypted circuit.
- The [TCP harness](../tcp.py) uses one simulated client process, a streaming
  evaluator process and a separate collector process on localhost. The
  collector retains the secret key. Framed bytes count ciphertexts and
  four-byte length prefixes. Ingestion overlaps sending. Client time
  includes backpressure. Validation timing begins after the last block
  is masked and added. The end-to-end batch timer runs from a start signal
  through aggregate decryption and unpacking. Stream time also includes
  diagnostic and correctness checks. Peak RSS is cumulative per process.
- The [Prio3 harness](../measure.rs) uses two aggregators, maximum value 15,
  length 2, chunk length 2 and a fresh verification key per batch. It
  runs after BFV finishes. Per-stage timers exclude key generation,
  measurement construction, network transfer and reference checks.
  The combined time is the sum of those stages. Do not compare it as
  equivalent to a deployed DAP service.
- A host-local success does not establish a safe production deployment.
  Reassess with a specified arrival distribution, concurrency, geographic
  bandwidth and latency, multiple machines, failure handling and release
  controls before sizing a service. Three local roles are not independently
  administered trust domains.

## Reproduce

From the parent `scale` folder, install the same dependencies as for the
[smaller experiments](../README.md). Use a new directory for results.
The TCP process needs several GiB of temporary space for key handoff.
It streams ciphertexts and does not store individual reports.

```sh
set -e
mkdir fresh
python tcp.py --sustained > fresh/bfv.csv
cargo run --release --locked -- --sustained > fresh/prio.csv
python sustained/analyse.py fresh
```

To audit archived measurements without running encryption, use
`python sustained/analyse.py`. The analysis checks ordered batch counts,
bytes, diagnostic noise budgets, stream timing and integer sums.
