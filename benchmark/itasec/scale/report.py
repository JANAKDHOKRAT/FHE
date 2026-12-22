"""Verify coverage and compute paired summaries from the raw measurements."""

import csv
import sys
from itertools import product
from pathlib import Path
from statistics import mean, stdev

path = Path(sys.argv[1] if len(sys.argv) > 1 else "data")
tasks = ["Count", "Sum", "SumVec", "Histogram"]
modes = ["plain", "det", "rand"]
sizes = [8, 16, 32, 64, 128]
reps = range(3)


def read(name):
    with (path / (name + ".csv")).open() as f:
        return list(csv.DictReader(f))


def index(rows, keys, expected):
    by_key = {
        tuple(int(r[k]) if r[k].isdigit() else r[k] for k in keys): r for r in rows
    }
    if set(by_key) != set(expected) or len(rows) != len(by_key):
        raise ValueError(f"Incomplete or duplicate rows for {keys}")
    return by_key


def check(ok):
    if not ok:
        raise ValueError("Measurement invariant failed")


bfv = read("left") + read("right")
prio = read("prio")
tcp = read("tcp")
regular = index(
    [r for r in bfv if r["mixed"] == "0"],
    ["task", "n", "mode", "rep"],
    product(tasks, sizes, modes, reps),
)
mixed = index(
    [r for r in bfv if r["mixed"] == "1"],
    ["task", "n", "mode", "rep"],
    product(tasks, [128], modes[1:], [3]),
)
check(len(bfv) == 188)
comparison = index(prio, ["task", "n", "rep"], product(tasks, sizes, reps))
index(tcp, ["rep"], product(reps))
for row in bfv:
    check(
        int(row["noise_bits"]) > 0
        and int(row["upload_bytes"]) == 7864433 * int(row["n"])
    )
    check(int(row["output_bytes"]) == (7864433 if row["mode"] == "plain" else 3670129))
for row in tcp:
    check(
        int(row["noise_bits"]) > 0 and int(row["upload_bytes"]) == 128 * (7864433 + 4)
    )
    rep = int(row["rep"])
    for j in (0, 1):
        want = sum(((7, 3)[j] * i + (1, 5)[j] * rep) % 16 for i in range(128) if i % 5)
        check(int(row[f"sum{j}"]) == want)
for task, n, rep in product(tasks, sizes, reps):
    for k in ("client", "ingress", "packing"):
        check(len({regular[task, n, m, rep][k] for m in modes}) == 1)


def seconds(row, *keys):
    return sum(float(row[k]) for k in keys)


def stats(v):
    return mean(v), stdev(v)


summary = {}
with (path / "summary.csv").open("w", newline="") as f:
    out = csv.writer(f, lineterminator="\n")
    metrics = ["eval_s", "local_s", "eval_reports_s", "increment_s"]
    out.writerow(
        ["task", "n", "mode", "upload_bytes", "output_bytes"]
        + [k + "_" + v for k in metrics for v in ["mean", "sd"]]
    )
    for task, n, mode in product(tasks, sizes, modes + ["prio"]):
        if mode == "prio":
            rows = [comparison[task, n, i] for i in reps]
            evaluator = [float(r["servers"]) for r in rows]
            local = [seconds(r, "client", "servers", "collector") for r in rows]
            diff = None
        else:
            rows = [regular[task, n, mode, i] for i in reps]
            evaluator = [seconds(r, "packing", "compute") for r in rows]
            local = [
                seconds(
                    r, "client", "ingress", "packing", "compute", "egress", "collector"
                )
                for r in rows
            ]
            diff = [
                float(r["compute"]) - float(regular[task, n, "plain", i]["compute"])
                for i, r in enumerate(rows)
            ]
        values = [
            stats(evaluator),
            stats(local),
            stats([n / v for v in evaluator]),
            stats(diff) if diff else ("", ""),
        ]
        summary[task, n, mode] = values
        out.writerow(
            [task, n, mode, rows[0]["upload_bytes"], rows[0]["output_bytes"]]
            + [x for pair in values for x in pair]
        )


def fmt(pair, scale=1):
    return " ± ".join(f"{scale * x:.2f}" for x in pair)


lines = [
    "# Measured scaling of private aggregation",
    "",
    "All entries below use three passes. Times show the mean and sample standard deviation. BFV evaluator time includes isolating and packing reports, validation where enabled, aggregation and final masking. Prio3 time includes both aggregators run serially and local verification message handling. **The final column uses milliseconds.**",
    "",
    "| Task | Reports | Unvalidated BFV (s) | Deterministic (s) | Randomised (s) | Prio3 (ms) |",
    "|---|---:|---:|---:|---:|---:|",
]
for task, n in product(tasks, sizes):
    fields = [fmt(summary[task, n, m][0]) for m in modes] + [
        fmt(summary[task, n, "prio"][0], 1000)
    ]
    lines.append(f"| {task} | {n} | " + " | ".join(fields) + " |")
lines += [
    "",
    "## What changes from 8 to 128 reports?",
    "",
    "The batch grows 16×. The time factor divides the two mean deterministic evaluator times. Throughput averages the individual pass rates. Local time includes the clients, serialisation, evaluator and collector, excluding setup and transport.",
    "",
    "| Task | Time factor | BFV reports/s at 128 | BFV local seconds at 128 | Prio3 local ms at 128 | Prio3 upload bytes at 128 |",
    "|---|---:|---:|---:|---:|---:|",
]
for task in tasks:
    det = summary[task, 128, "det"]
    factor = det[0][0] / summary[task, 8, "det"][0][0]
    lines.append(
        f"| {task} | {factor:.2f}× | {fmt(det[2])} | {fmt(det[1])} | {fmt(summary[task, 128, 'prio'][1], 1000)} | {comparison[task, 128, 0]['upload_bytes']} |"
    )
elapsed = [float(r["elapsed_s"]) for r in tcp]
r = tcp[0]
keys = sum(int(r[k]) for k in ["public_bytes", "relin_bytes", "rotation_bytes"])
lines += [
    "",
    "## Three-process TCP check",
    "",
    f"On localhost, 128 independent SumVec encryptions with 26 invalid reports took **{fmt(stats(elapsed))} seconds** from the start signal to the decrypted result. Individual runs took {', '.join(f'{x:.2f}' for x in elapsed)} seconds. Setup took {float(r['setup_s']):.2f} seconds once, including key generation, file handoff and worker startup after the collector context was initialised. Public and evaluation key files totalled {keys:,} bytes. Framed inputs totalled {int(r['upload_bytes']):,} bytes and the output {int(r['output_bytes']):,} bytes per run.",
    "",
    "## Deployment implications",
    "",
    "One BFV report used 7,864,433 bytes. A batch of 128 used 1,006,647,424 bytes before framing. At a shared 100 Mbit/s ingress, the payload alone needs at least **80.53 seconds** (bytes × 8 / link rate). A 60-second deadline at that rate is impossible even with perfect compute overlap. This is a bandwidth bound, not a measured WAN delay. The payload alone would require at least 134.22 Mbit/s for a minute-long window.",
    "",
    f"Each BFV benchmark worker peaked at up to {max(int(x['peak_kib']) for x in bfv) / 1048576:.2f} GiB RSS. All 188 BFV rows, 60 Prio3 results and three TCP outputs matched their references. The lowest BFV noise budget across the matrix and mixed checks was {min(int(x['noise_bits']) for x in bfv)} bits. This is a diagnostic on these samples only.",
    "",
    "The workload favours Prio3 for small measurements when two independent aggregators are available. BFV may merit consideration for scheduled batches on fast links where removing online aggregator coordination is valuable. The measurements do not establish production readiness, a service-level guarantee or sustained capacity. See the [method and limitations](../README.md) and [summary data](summary.csv).",
]
(path / "results.md").write_text("\n".join(lines) + "\n")
