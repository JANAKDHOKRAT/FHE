"""Audit the cross-backend matrix and regenerate tables."""

import csv
import sys
from itertools import product
from pathlib import Path
from statistics import mean, stdev

folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
tasks = ["Count", "Sum", "SumVec", "Histogram"]
schemes = ["BFV-det", "BFV-rand", "BGV-det", "BGV-rand", "GINX"]


def require(ok, where):
    if not ok:
        raise ValueError(where)


def oracle(task, vectors):
    verdict = []
    total = [0] * {"Count": 1, "Sum": 1, "SumVec": 2, "Histogram": 4}[task]
    for v in vectors:
        ok = set(v) <= {0, 1} and (task != "Histogram" or sum(v) == 1)
        verdict.append(int(ok))
        if ok:
            decoded = (
                v
                if task in ("Count", "Histogram")
                else [
                    int("".join(map(str, v[i : i + 4][::-1])), 2)
                    for i in range(0, len(v), 4)
                ]
            )
            total = [a + b for a, b in zip(total, decoded, strict=True)]
    return verdict, total


def numbers(field):
    return list(map(int, field.split()))


expected = {}
with (folder / "inputs.csv").open() as f:
    for task, rep, *rows in csv.reader(f):
        require(len(rows) == 4 and (task, int(rep)) not in expected, task)
        expected[task, int(rep)] = oracle(task, list(map(numbers, rows)))
require(set(expected) == set(product(tasks, range(4))), "fixture coverage")
records = {}
for file in ["bfv", "bgv", "boolean"]:
    with (folder / (file + ".csv")).open() as f:
        for row in csv.DictReader(f):
            task, rep, scheme = row["task"], int(row["rep"]), row["scheme"]
            key = (task, rep, scheme)
            require(key not in records, key)
            require(
                (numbers(row["flags"]), numbers(row["aggregate"]))
                == expected[task, rep],
                key,
            )
            require(
                all(
                    float(row[k]) > 0
                    for k in [
                        "client_s",
                        "eval_s",
                        "collector_s",
                        "report_bytes",
                        "output_bytes",
                        "ops",
                    ]
                ),
                key,
            )
            records[key] = row
require(set(records) == set(product(tasks, range(4), schemes)), "incomplete experiment")
lines = [
    "# Matched private aggregation measurements",
    "",
    "All 80 four-report runs matched the independent reference for every decision and aggregate. The primary table uses three mixed batches per cell. Each contains two valid and two invalid reports. Times are seconds per batch, mean ± sample standard deviation. Setup, serialization and test-only checks are excluded. [Methods and limitations](README.md).",
    "",
    "| Task | BFV deterministic | BFV randomised | BGV deterministic | BGV randomised | Boolean GINX |",
    "|---|---:|---:|---:|---:|---:|",
]
with (folder / "summary.csv").open("w", newline="") as f:
    out = csv.writer(f, lineterminator="\n")
    metrics = ["client_s", "eval_s", "collector_s", "local_s"]
    out.writerow(
        [
            "task",
            "scheme",
            "mixed_reps",
            "report_bytes",
            "output_bytes",
            "setup_s",
            "rotations_or_gates",
            "valid_only_eval_s",
        ]
        + [m + "_" + q for m in metrics for q in ["mean", "sd"]]
    )
    for task in tasks:
        fields = [task]
        for scheme in schemes:
            cases = [records[task, i, scheme] for i in range(4)]
            r = cases[0]
            for k in ["ops", "report_bytes", "output_bytes"]:
                require(len({x[k] for x in cases}) == 1, (task, scheme, k))
            for x in cases:
                x["local_s"] = sum(float(x[m]) for m in metrics[:-1])
            stats = []
            for m in metrics:
                series = [float(x[m]) for x in cases[:3]]
                stats.extend([mean(series), stdev(series)])
                if m == "eval_s":
                    fields.append(f"{mean(series):.3f} ± {stdev(series):.3f}")
            out.writerow(
                [
                    task,
                    scheme,
                    3,
                    r["report_bytes"],
                    r["output_bytes"],
                    r["setup_s"],
                    r["ops"],
                    cases[-1]["eval_s"],
                    *stats,
                ]
            )
        lines.append("| " + " | ".join(fields) + " |")
lines += [
    "",
    "## Serialized input bytes per report",
    "",
    "| Task | BFV | BGV | Boolean GINX |",
    "|---|---:|---:|---:|",
]
for task in tasks:
    lines.append(
        "| "
        + task
        + " | "
        + " | ".join(
            f"{int(records[task, 0, s]['report_bytes']):,}"
            for s in ["BFV-det", "BGV-det", "GINX"]
        )
        + " |"
    )
lines += [
    "",
    "## All-valid check",
    "",
    "One additional batch per task and method, excluded from the mixed-batch means. Each method returned the same output. See [summary](summary.csv) for these single-run timings, local totals, setup costs, output sizes and operation counts.",
    "",
    "| Task | Accepted reports | Decrypted result |",
    "|---|---:|---|",
]
for task in tasks:
    lines.append(f"| {task} | 4 | {expected[task, 3][1]} |")
lines += [
    "",
    "Results apply to the specified implementations, small domains and batch size. A change of field, security profile, vector length, soundness target or batch size can change the relative costs.",
]
(folder / "results.md").write_text("\n".join(lines) + "\n")
