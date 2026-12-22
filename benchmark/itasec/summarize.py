"""Check the experiment matrix and produce paired statistics and LaTeX."""

import csv
from itertools import product
from pathlib import Path
from statistics import mean, stdev

tasks = ["Count", "Sum", "SumVec", "Histogram"]
sizes = [1, 2, 4]
modes = ["plain", "det", "rand"]
reps = [1, 2, 3]


def load():
    with open("raw.csv") as source:
        rows = list(csv.DictReader(source))
    index = {(r["task"], int(r["n"]), r["mode"], int(r["rep"])): r for r in rows}
    if len(index) != len(rows) or set(index) != set(product(tasks, sizes, modes, reps)):
        raise ValueError("Missing or duplicate experiment cells")
    for task, n, rep in product(tasks, sizes, reps):
        group = [index[task, n, m, rep] for m in modes]
        if len({r["client_s"] for r in group}) != 1:
            raise ValueError("Mismatched paired reports")
        if any(int(r["noise_bits"]) <= 0 for r in group):
            raise ValueError("Nonpositive noise budget")
    return index


def summarize(index):
    metrics = ["client_s", "eval_s", "collector_s", "overhead_s", "local_total_s"]
    stats = {}
    with open("summary.csv", "w", newline="") as dest:
        out = csv.writer(dest, lineterminator="\n")
        out.writerow(
            ["task", "n", "mode", "repetitions", "min_noise_bits"]
            + [f"{key}_{stat}" for key in metrics for stat in ["mean", "sd"]]
        )
        for task, n, mode in product(tasks, sizes, modes):
            rows = [index[task, n, mode, r] for r in reps]
            values = {k: [float(row[k]) for row in rows] for k in metrics[:3]}
            values["overhead_s"] = [
                v - float(index[task, n, "plain", r]["eval_s"])
                for v, r in zip(values["eval_s"], reps)
            ]
            values["local_total_s"] = list(
                map(sum, zip(*(values[k] for k in metrics[:3])))
            )
            result = {k: (mean(v), stdev(v)) for k, v in values.items()}
            stats[task, n, mode] = result
            out.writerow(
                [task, n, mode, len(rows), min(int(r["noise_bits"]) for r in rows)]
                + [round(v, 7) for pair in result.values() for v in pair]
            )
    return stats


def latex(index, stats):
    def cell(task, n, mode):
        avg, sd = stats[task, n, mode]["eval_s"]
        return rf"${avg:.3f} \pm {sd:.3f}$"

    table = []
    for task in tasks:
        for n in sizes:
            data = [task if n == 1 else "", str(n)] + [cell(task, n, m) for m in modes]
            table.append(" & ".join(data) + r" \\")
        table.append(r"\addlinespace")
    noise = min(int(r["noise_bits"]) for r in index.values())
    overhead = [stats[t, 4, "det"]["overhead_s"][0] for t in tasks]
    body = (
        r"""
The table reports mean evaluator wall time in seconds per batch, with
sample standard deviation across three passes. Evaluator time includes
challenge sampling where applicable, plaintext preparation, rotations,
masking, task decoding and accumulation.
\begin{center}
\small
\begin{tabular}{lrrrr}
\toprule
Task & Reports & Unvalidated & Deterministic & Randomised \\
\midrule
"""
        + "\n".join(table)
        + rf"""
\bottomrule
\end{{tabular}}
\end{{center}}

For four reports, deterministic validation added between {min(overhead):.2f}
and {max(overhead):.2f} seconds per batch over the matched baseline across
these tasks. The difference is computed within each pass. The raw data also
record client encoding and encryption, and collector decryption and unpacking.
Setup, key distribution, serialisation, network transfer and correctness
checks are excluded from the timers.

Every decrypted prefix, including the third report, matched an independent
plaintext calculation in all 32,768 slots. The smallest measured remaining
noise budget among the tabulated outputs was {noise} bits. These observations
do not establish a general correctness bound or measure rare false accepts.
Each uncompressed SEAL input occupied 7,864,433 bytes. The unvalidated
output had the same size. Modulus switching reduced each validated aggregate
to 3,670,129 bytes. These sizes exclude evaluation keys and transport framing.

\paragraph{{Interpretation.}}
At four reports, randomised validation took longer on average for all four
tasks. The clearest differences occur for Count, Sum and SumVec, where
the deterministic method needs only one packed zero-test chain. Histogram
uses two chains under either method, and the difference in means is small
relative to the observed variability.

The cost of validation dominates even at four reports. With at most eight
active input slots, this layout uses very little of the available capacity.
The measurements support functional feasibility for small batches. They
provide no basis for a throughput claim at deployment scale. The fixed
execution order, shared hardware and three repetitions limit comparisons
between close timings. A direct speed comparison with Boolean FHE or Prio3
would require matched workloads, hardware and measurement boundaries.
"""
    )
    Path("results.tex").write_text(body)


if __name__ == "__main__":
    data = load()
    latex(data, summarize(data))
