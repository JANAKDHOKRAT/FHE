# Eligibility queries on 10,000 synthetic records

Three passes per design. Times show mean ± sample standard deviation. All outputs matched the reference. See [design and limits](README.md).

## BFV with one retained upload per pass

| Query | Decrypted result | Evaluator s | Output handling s | Output bytes |
|---|---|---:|---:|---:|
| Q1 | [223] | 4.575 ± 0.105 | 0.017 ± 0.009 | 2097265 |
| Q2 | [254] | 3.715 ± 0.044 | 0.011 ± 0.002 | 2097265 |
| Q3 | [31, 55, 70, 98] | 9.975 ± 1.461 | 0.050 ± 0.009 | 8389060 |
| Q4 | [325] | 3.487 ± 0.094 | 0.013 ± 0.004 | 2097265 |

Key and context setup took 1.25 s once. Each pass uploaded 134,224,960 bytes. Encoding, encryption and the in-memory input round trip took 1.008 ± 0.086 s. No hospital sent new inputs for Q2–Q4.

## Prio3 per submission round

| Measurement | Reports | Client prep + VDAF ms | Upload bytes | Exchange bytes | Output bytes |
|---|---:|---:|---:|---:|---:|
| count1 | 10000 | 106.731 ± 5.364 | 800000 | 320000 | 16 |
| sum1 | 4 | 0.203 ± 0.014 | 1536 | 96 | 16 |
| count2 | 10000 | 103.663 ± 0.582 | 800000 | 320000 | 16 |
| sum2 | 4 | 0.190 ± 0.045 | 1536 | 96 | 16 |
| count4 | 10000 | 101.616 ± 2.071 | 800000 | 320000 | 16 |
| sum4 | 4 | 0.161 ± 0.002 | 1536 | 96 | 16 |
| hist4 | 10000 | 451.022 ± 12.583 | 4160000 | 1600000 | 160 |
| vec4 | 4 | 0.467 ± 0.039 | 5696 | 1408 | 128 |
| hist8 | 10000 | 514.403 ± 5.597 | 6080000 | 1600000 | 288 |
| vec8 | 4 | 0.609 ± 0.067 | 9792 | 1408 | 256 |

Count and Sum suffixes denote Q1, Q2 or Q4. Histogram and SumVec suffixes count eligible cells. Each Histogram also includes one other bucket.

## What a later policy change costs

Starting with just Q1, a fresh Q2 submission adds 800,000 input bytes for patient Count or 1,536 bytes for four hospital Sum reports. Starting with four age bands already covers Q1–Q3. To add Q4, request a fresh Q4 count or sum. With eight cells from the start, all four answers are available locally. Those cells expose more detailed statistics than a single released count.

The aggregate of 223 alone cannot determine the count of 254. The missing 31 people aged 56–60 are included in Q2. A further 71 people meet the higher income cutoff. Retaining encrypted attributes allowed the evaluator to recompute each answer without clients and without first releasing the eight-cell table. Releasing related answers still reveals differences.
