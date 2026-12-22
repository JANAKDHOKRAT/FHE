# Measured scaling of private aggregation

All entries below use three passes. Times show the mean and sample standard deviation. BFV evaluator time includes isolating and packing reports, validation where enabled, aggregation and final masking. Prio3 time includes both aggregators run serially and local verification message handling. **The final column uses milliseconds.**

| Task | Reports | Unvalidated BFV (s) | Deterministic (s) | Randomised (s) | Prio3 (ms) |
|---|---:|---:|---:|---:|---:|
| Count | 8 | 1.11 ± 0.13 | 5.79 ± 0.64 | 10.70 ± 1.29 | 0.05 ± 0.00 |
| Count | 16 | 1.85 ± 0.50 | 7.81 ± 2.55 | 10.44 ± 0.70 | 0.10 ± 0.00 |
| Count | 32 | 2.55 ± 0.25 | 7.04 ± 0.49 | 11.16 ± 0.69 | 0.19 ± 0.01 |
| Count | 64 | 4.68 ± 0.53 | 10.32 ± 2.25 | 15.70 ± 4.23 | 0.44 ± 0.06 |
| Count | 128 | 7.67 ± 0.65 | 11.44 ± 0.49 | 16.83 ± 2.53 | 0.76 ± 0.01 |
| Sum | 8 | 1.76 ± 0.12 | 6.74 ± 0.87 | 13.10 ± 1.14 | 0.12 ± 0.04 |
| Sum | 16 | 2.52 ± 0.53 | 7.96 ± 0.75 | 13.34 ± 0.77 | 0.14 ± 0.00 |
| Sum | 32 | 3.32 ± 0.47 | 8.32 ± 1.45 | 14.01 ± 1.19 | 0.36 ± 0.08 |
| Sum | 64 | 5.56 ± 1.22 | 11.04 ± 2.00 | 16.61 ± 3.02 | 0.56 ± 0.02 |
| Sum | 128 | 9.24 ± 1.98 | 13.53 ± 1.85 | 19.43 ± 3.23 | 1.21 ± 0.05 |
| SumVec | 8 | 1.65 ± 0.21 | 7.19 ± 1.07 | 14.15 ± 4.88 | 0.30 ± 0.11 |
| SumVec | 16 | 2.04 ± 0.12 | 7.38 ± 1.28 | 13.86 ± 4.19 | 0.40 ± 0.02 |
| SumVec | 32 | 3.08 ± 0.53 | 8.32 ± 1.70 | 15.84 ± 2.72 | 0.85 ± 0.06 |
| SumVec | 64 | 5.02 ± 0.72 | 12.24 ± 3.83 | 15.55 ± 2.41 | 1.62 ± 0.05 |
| SumVec | 128 | 8.10 ± 0.88 | 13.28 ± 2.32 | 19.21 ± 2.16 | 3.84 ± 0.18 |
| Histogram | 8 | 1.14 ± 0.01 | 12.94 ± 0.71 | 13.90 ± 1.67 | 0.19 ± 0.00 |
| Histogram | 16 | 1.90 ± 0.26 | 14.98 ± 2.82 | 18.53 ± 5.56 | 0.43 ± 0.07 |
| Histogram | 32 | 3.59 ± 1.41 | 17.16 ± 2.58 | 16.33 ± 2.81 | 0.82 ± 0.10 |
| Histogram | 64 | 5.58 ± 1.31 | 16.72 ± 1.48 | 16.29 ± 0.56 | 1.54 ± 0.03 |
| Histogram | 128 | 9.41 ± 1.29 | 23.40 ± 3.75 | 22.10 ± 2.93 | 3.46 ± 0.16 |

## What changes from 8 to 128 reports?

The batch grows 16×. The time factor divides the two mean deterministic evaluator times. Throughput averages the individual pass rates. Local time includes the clients, serialisation, evaluator and collector, excluding setup and transport.

| Task | Time factor | BFV reports/s at 128 | BFV local seconds at 128 | Prio3 local ms at 128 | Prio3 upload bytes at 128 |
|---|---:|---:|---:|---:|---:|
| Count | 1.97× | 11.20 ± 0.46 | 20.59 ± 1.44 | 1.25 ± 0.04 | 10240 |
| Sum | 2.01× | 9.59 ± 1.42 | 23.63 ± 3.69 | 1.80 ± 0.15 | 24576 |
| SumVec | 1.85× | 9.83 ± 1.62 | 22.77 ± 3.58 | 6.50 ± 0.35 | 75776 |
| Histogram | 1.81× | 5.57 ± 0.98 | 34.37 ± 4.89 | 6.09 ± 0.46 | 51200 |

## Three-process TCP check

On localhost, 128 independent SumVec encryptions with 26 invalid reports took **15.49 ± 0.28 seconds** from the start signal to the decrypted result. Individual runs took 15.76, 15.20, 15.51 seconds. Setup took 10.06 seconds once, including key generation, file handoff and worker startup after the collector context was initialised. Public and evaluation key files totalled 1,770,282,395 bytes. Framed inputs totalled 1,006,647,936 bytes and the output 3,670,133 bytes per run.

## Deployment implications

One BFV report used 7,864,433 bytes. A batch of 128 used 1,006,647,424 bytes before framing. At a shared 100 Mbit/s ingress, the payload alone needs at least **80.53 seconds** (bytes × 8 / link rate). A 60-second deadline at that rate is impossible even with perfect compute overlap. This is a bandwidth bound, not a measured WAN delay. The payload alone would require at least 134.22 Mbit/s for a minute-long window.

Each BFV benchmark worker peaked at up to 2.37 GiB RSS. All 188 BFV rows, 60 Prio3 results and three TCP outputs matched their references. The lowest BFV noise budget across the matrix and mixed checks was 54 bits. This is a diagnostic on these samples only.

The workload favours Prio3 for small measurements when two independent aggregators are available. BFV may merit consideration for scheduled batches on fast links where removing online aggregator coordination is valuable. The measurements do not establish production readiness, a service-level guarantee or sustained capacity. See the [method and limitations](../README.md) and [summary data](summary.csv).
