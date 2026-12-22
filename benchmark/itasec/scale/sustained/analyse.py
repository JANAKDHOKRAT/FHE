"""Audit the sustained-run logs and write a Markdown report."""

import csv
import sys
from pathlib import Path
from statistics import mean, stdev

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent


def read(name):
    with (root / name).open() as source:
        rows = list(csv.DictReader(source))
    if [int(row["rep"]) for row in rows] != list(range(10)):
        raise ValueError(f"Expected ten ordered batches in {name}")
    if any(int(r["n"]) != 1024 for r in rows):
        raise ValueError("Batch size changed")
    return rows


def check(ok, rep):
    if not ok:
        raise ValueError(f"Failed consistency check on batch {rep}")


def values(rows, key):
    return [float(r[key]) for r in rows]


def stats(v):
    return f"{mean(v):.2f} ± {stdev(v):.2f}"


bfv = read("bfv.csv")
prio = read("prio.csv")
previous = 0
for rep, (r, q) in enumerate(zip(bfv, prio)):
    invalid = 205 if rep % 2 else 0
    check(int(r["invalid"]) == invalid and int(r["noise_bits"]) > 0, rep)
    check(
        int(r["upload_bytes"]) == 1024 * (7864433 + 4)
        and int(r["output_bytes"]) == 3670133,
        rep,
    )
    check(float(r["stream_s"]) - previous >= float(r["elapsed_s"]) > 0, rep)
    previous = float(r["stream_s"])
    for j in [0, 1]:
        want = sum(
            ((7, 3)[j] * i + (1, 5)[j] * rep) % 16
            for i in range(1024)
            if not invalid or i % 5
        )
        check(int(r[f"sum{j}"]) == want, rep)
    check(q["task"] == "SumVec" and int(q["upload_bytes"]) == 592 * 1024, rep)
    check(all(float(q[k]) > 0 for k in ("client", "servers", "collector")), rep)

times = values(bfv, "elapsed_s")
total = values(bfv, "stream_s")[-1]
uploaded = sum(int(r["upload_bytes"]) for r in bfv)
keys = sum(int(bfv[0][k]) for k in ("public_bytes", "relin_bytes", "rotation_bytes"))
local = [
    1000 * sum(float(r[k]) for k in ("client", "servers", "collector")) for r in prio
]
report = f"""# Sustained SumVec workload

A single client process generated **10,240 fresh BFV encryptions** across ten
back-to-back batches of 1,024. The evaluator processed them over loopback TCP
and returned one encrypted result per batch to a separate collector.
All ten results matched the integer reference, including the inactive slots.
The five mixed batches excluded 1,025 out-of-domain reports in total.

| BFV measurement | Observed value |
|---|---:|
| Stream time after setup, including between-batch checks | {total:.2f} s |
| Submitted reports per second over the stream | {10240 / total:.2f} |
| Valid contributions per second | {9215 / total:.2f} |
| All-valid batch, mean ± sample SD (5 runs) | {stats(times[::2])} s |
| Mixed batch, mean ± sample SD (5 runs) | {stats(times[1::2])} s |
| All batches, mean ± sample SD | {stats(times)} s |
| Fastest to slowest batch | {min(times):.2f}–{max(times):.2f} s |
| Client generation and send, overlapping ingestion | {stats(values(bfv, "client_send_s"))} s |
| Validation and reduction after ingestion | {stats(values(bfv, "validate_reduce_s"))} s |
| One-time setup after initial context creation | {float(bfv[0]["setup_s"]):.2f} s |
| Public and evaluation key files | {keys:,} bytes |
| Peak evaluator process RSS | {max(values(bfv, "server_kib")) / 1048576:.2f} GiB |
| Framed uploads over the whole run | {uploaded:,} bytes |
| Minimum observed output noise budget | {int(min(values(bfv, "noise_bits")))} bits |

## What this means for capacity

At a hypothetical target of one batch every minute, this implementation
would need 17.07 submitted reports/s. **{sum(t <= 60 for t in times)} of 10**
batches completed in 60 seconds. A single batch sent {uploaded / 10 / 1e9:.3f} GB
of framed input. At a shared 1 Gbit/s this alone would require at least
{uploaded / 10 * 8 / 1e9:.2f} seconds, assuming no overhead. This bandwidth calculation
is a lower bound. No external link was measured.

## Prio3 reference

Ten all-valid Prio3SumVec batches of the same size took **{stats(local)} ms**
per batch across the locally timed stages, including proof generation, both
aggregators' verification and accumulation, and collection. Client VDAF
payloads were {int(prio[0]["upload_bytes"]):,} bytes per batch, excluding
nonces and transport. The two aggregators ran serially in one Rust process.
The five even-numbered batches use the same valid inputs as BFV.
The other five use valid counterparts of the mixed batches.
The BFV measurements include TCP while the Prio3 measurements omit it.
These results do not isolate protocol speed or measure a production service.

See [method and reproduction](README.md), [BFV log](bfv.csv) and [Prio3 log](prio.csv).
"""
(root / "results.md").write_text(report)
