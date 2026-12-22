# Sustained SumVec workload

A single client process generated **10,240 fresh BFV encryptions** across ten
back-to-back batches of 1,024. The evaluator processed them over loopback TCP
and returned one encrypted result per batch to a separate collector.
All ten results matched the integer reference, including the inactive slots.
The five mixed batches excluded 1,025 out-of-domain reports in total.

| BFV measurement | Observed value |
|---|---:|
| Stream time after setup, including between-batch checks | 946.84 s |
| Submitted reports per second over the stream | 10.81 |
| Valid contributions per second | 9.73 |
| All-valid batch, mean ± sample SD (5 runs) | 96.30 ± 7.62 s |
| Mixed batch, mean ± sample SD (5 runs) | 93.03 ± 4.82 s |
| All batches, mean ± sample SD | 94.66 ± 6.25 s |
| Fastest to slowest batch | 86.64–107.10 s |
| Client generation and send, overlapping ingestion | 87.19 ± 6.23 s |
| Validation and reduction after ingestion | 7.34 ± 1.13 s |
| One-time setup after initial context creation | 16.74 s |
| Public and evaluation key files | 2,147,774,840 bytes |
| Peak evaluator process RSS | 2.64 GiB |
| Framed uploads over the whole run | 80,531,834,880 bytes |
| Minimum observed output noise budget | 47 bits |

## What this means for capacity

At a hypothetical target of one batch every minute, this implementation
would need 17.07 submitted reports/s. **0 of 10**
batches completed in 60 seconds. A single batch sent 8.053 GB
of framed input. At a shared 1 Gbit/s this alone would require at least
64.43 seconds, assuming no overhead. This bandwidth calculation
is a lower bound. No external link was measured.

## Prio3 reference

Ten all-valid Prio3SumVec batches of the same size took **53.09 ± 5.52 ms**
per batch across the locally timed stages, including proof generation, both
aggregators' verification and accumulation, and collection. Client VDAF
payloads were 606,208 bytes per batch, excluding
nonces and transport. The two aggregators ran serially in one Rust process.
The five even-numbered batches use the same valid inputs as BFV.
The other five use valid counterparts of the mixed batches.
The BFV measurements include TCP while the Prio3 measurements omit it.
These results do not isolate protocol speed or measure a production service.

See [method and reproduction](README.md), [BFV log](bfv.csv) and [Prio3 log](prio.csv).
