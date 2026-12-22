# When does a changed policy require hospitals to submit again?

[Results](results.md) · [Download the interactive replay](demo.html) · [BFV circuit](demo.py) · [Prio3 workloads](prio.rs)

Open the downloaded HTML locally. The replay shows fixed verified counts and byte totals. It does not process patient data. This fictional example uses synthetic records only and makes no medical recommendations.

## The policy experiment

Every qualifying patient has diabetes and no existing subsidy. The age and income tests are strict. Income is encoded in whole thousands of euros. The question sequence simulates a policy change. All four queries were scripted before the run.

| Query | Additional conditions | Answer |
|---|---|---:|
| Q1 | Age > 60 and income < €25k | 223 |
| Q2 | Age > 55 and income < €25k | 254 |
| Q3 | Q2 by age 56–60, 61–69, 70–79, 80+ | 31, 55, 70, 98 |
| Q4 | Age > 55 and income < €30k | 325 |

The eight-cell table crosses the Q3 age bands with income below €25k or €25k–€29k. The second row is 4, 18, 26, 23. A collector with these eight totals can calculate every answer offline. A different cutoff inside a band generally requires more information. A more detailed initial summary could support additional changes while revealing more to its recipient.

For four hospitals, starting with just Q1 and requesting Q2, Q3 and Q4 separately used 10,304 input bytes in total (three Prio3Sum rounds plus one four-cell SumVec). Starting with four age bands and requesting Q4 later used 7,232 bytes in two rounds. Starting with eight cells used 9,792 bytes in one round. The two-round plan saves bytes at the cost of renewed contact. These are sums of measured submission payloads. The design assumes hospitals remain available with the same snapshot for any later submissions.

## What was measured

- [cohort.csv](cohort.csv) contains age, income in €1k, diabetes and current subsidy flags, no header. Python seed 4605, ten hand-selected boundary cases and four sequential blocks of 2,500. Both programs used exactly this file or the identical in-memory source. The distribution is artificial.
- [BFV](bfv.csv) uses the parent Python dependencies, SEAL BFVDefault tc128, degree 16384, plaintext modulus 65537, no bootstrapping. Each hospital sends 16 independently encrypted columns (seven bits each for age and income plus two flags), one slot per patient. All four queries use the same 64 ciphertexts within each pass. The evaluator computes encrypted comparisons, combines the indicators, adds hospitals and sums 4,096 slots with rotations by powers of two up to 2,048. Unused rows are zero-padded. A final mask keeps only slot zero per output. Every decoded slot was checked. The public thresholds are evaluated over encrypted bits. The replay chart uses Prio3 cells for illustrative breakdowns.
- [Prio3](prio.csv) uses the locked Rust crate and the parent two-aggregator verification harness. Patient-level Count uses one bit per person. Histogram uses one bucket per person, including a catch-all bucket. Hospital-level Sum and SumVec use bounds of 2,500 per component. Histogram chunk length is 2 and SumVec uses 8. [Preprocessing](preprocess.csv) includes computing each local rule or table. [Cells](cells.csv) records reference vectors after equality checks with both reconstructed tables. The direct counts and table-based counts are checked independently.
- Three fresh passes of each system were timed sequentially on a shared Linux Xeon Platinum 8573C host with a two-CPU quota. BFV setup was shared across passes. Upload includes encoding, encryption and in-memory serialisation and loading. Collection includes output serialisation, loading, decryption and unpacking. Prio3 timing sums preprocessing, sharding, both aggregators' verification and aggregation, and collection. Excludes key distribution, transport, DAP framing, workflow delays, data extraction and diagnostics. Prio3 upload counts encoded public and input shares, excluding nonces. BFV uploads count uncompressed ciphertext bytes. Timing boundaries differ. This is a local feasibility experiment.
- Unlike the earlier one-report-per-client workload, hospitals here already hold plaintext records and can pack them before encryption. BFV assumes honest feature encoding, binary flags and zero padding. This circuit evaluates eligibility and does **not** validate arbitrary malicious submissions. Prio3 verifies the submitted measurement domain. A valid hospital total need not reflect its underlying records. SumVec bounds apply per cell without a joint sum constraint. Neither approach attests diagnoses or prevents duplication.
- BFV offers flexibility when hospitals cannot resubmit and releasing a rich table would be excessive. It requires retention of sensitive ciphertexts and independent, protocol-following evaluator and collector roles. This test simulates roles in one process. It does not enforce key isolation, authorisation, secure deletion, or release privacy. Differences between releases can expose small groups. Any real deployment would need those controls and a review of the permitted queries.

## Reproduction

From this directory install the parent dependencies with `python -m pip install -r ../../requirements.txt`. With Python 3.12 and Rust/Cargo available, run `./run.sh rerun` using a fresh directory name. Run `python report.py` to audit archived CSV files and rebuild the results table without SEAL. The standalone HTML represents the archived cohort only.
