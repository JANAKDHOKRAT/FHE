# Matched private aggregation measurements

All 80 four-report runs matched the independent reference for every decision and aggregate. The primary table uses three mixed batches per cell. Each contains two valid and two invalid reports. Times are seconds per batch, mean ± sample standard deviation. Setup, serialization and test-only checks are excluded. [Methods and limitations](README.md).

| Task | BFV deterministic | BFV randomised | BGV deterministic | BGV randomised | Boolean GINX |
|---|---:|---:|---:|---:|---:|
| Count | 5.345 ± 0.323 | 10.198 ± 0.377 | 14.995 ± 3.121 | 20.774 ± 0.149 | 2.676 ± 0.164 |
| Sum | 5.699 ± 0.150 | 11.021 ± 0.851 | 13.631 ± 0.852 | 25.118 ± 1.350 | 13.146 ± 2.219 |
| SumVec | 6.296 ± 0.652 | 10.584 ± 1.089 | 13.768 ± 0.732 | 25.156 ± 1.030 | 24.554 ± 0.707 |
| Histogram | 9.813 ± 0.193 | 10.858 ± 1.227 | 27.045 ± 2.520 | 27.526 ± 1.232 | 14.604 ± 0.506 |

## Serialized input bytes per report

| Task | BFV | BGV | Boolean GINX |
|---|---:|---:|---:|
| Count | 7,864,433 | 32,512,429 | 8,245 |
| Sum | 7,864,433 | 32,512,429 | 32,917 |
| SumVec | 7,864,433 | 32,512,429 | 65,813 |
| Histogram | 7,864,433 | 32,512,429 | 32,917 |

## All-valid check

One additional batch per task and method, excluded from the mixed-batch means. Each method returned the same output. See [summary](summary.csv) for these single-run timings, local totals, setup costs, output sizes and operation counts.

| Task | Accepted reports | Decrypted result |
|---|---:|---|
| Count | 4 | [2] |
| Sum | 4 | [38] |
| SumVec | 4 | [38, 10] |
| Histogram | 4 | [1, 1, 1, 1] |

Results apply to the specified implementations, small domains and batch size. A change of field, security profile, vector length, soundness target or batch size can change the relative costs.
