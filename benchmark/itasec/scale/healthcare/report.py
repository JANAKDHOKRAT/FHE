"""Audit aggregates and generate the benchmark tables."""

import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev


def read(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def check(ok):
    if not ok:
        raise ValueError("incomplete or inconsistent measurements")


def fmt(v):
    return f"{mean(v):.3f} ± {stdev(v):.3f}"


with open("cohort.csv") as f:
    rows = [tuple(map(int, r)) for r in csv.reader(f)]
check(len(rows) == 10000)
cells = [0] * 8
for age, y, d, s in rows:
    if age > 55 and y < 30 and d and not s:
        cells[4 * (y >= 25) + (age > 60) + (age >= 70) + (age >= 80)] += 1
answers = [[sum(cells[1:4])], [sum(cells[:4])], cells[:4], [sum(cells)]]
with open("cells.csv") as f:
    check(
        list(csv.reader(f))
        == [
            [str(i), str(b), " ".join(map(str, cells[:b]))]
            for i in range(3)
            for b in (4, 8)
        ]
    )
bfv = read("bfv.csv")
check(len(bfv) == 12)
table = [
    "# Eligibility queries on 10,000 synthetic records",
    "",
    "Three passes per design. Times show mean ± sample standard deviation. All outputs matched the reference. See [design and limits](README.md).",
    "",
    "## BFV with one retained upload per pass",
    "",
    "| Query | Decrypted result | Evaluator s | Output handling s | Output bytes |",
    "|---|---|---:|---:|---:|",
]
for q, answer in enumerate(answers, 1):
    g = [r for r in bfv if int(r["query"]) == q]
    check([int(r["rep"]) for r in g] == list(range(3)))
    for r in g:
        check(
            list(map(int, r["result"].split())) == answer
            and int(r["min_noise_bits"]) > 0
        )
        check(int(r["input_bytes"]) == (134224960 if q == 1 else 0))
    table.append(
        f"| Q{q} | {answer} | {fmt([float(r['eval_s']) for r in g])} | {fmt([float(r['collect_s']) for r in g])} | {g[0]['output_bytes']} |"
    )
table += [
    "",
    f"Key and context setup took {float(bfv[0]['setup_s']):.2f} s once. Each pass uploaded 134,224,960 bytes. Encoding, encryption and the in-memory input round trip took {fmt([float(r['upload_s']) for r in bfv if r['query'] == '1'])} s. No hospital sent new inputs for Q2–Q4.",
    "",
    "## Prio3 per submission round",
    "",
    "| Measurement | Reports | Client prep + VDAF ms | Upload bytes | Exchange bytes | Output bytes |",
    "|---|---:|---:|---:|---:|---:|",
]
prep = {(r["task"], r["rep"]): float(r["preprocess_s"]) for r in read("preprocess.csv")}
groups = defaultdict(list)
for r in read("prio.csv"):
    groups[r["task"]].append(r)
check(len(groups) == 10 and len(prep) == 30)
for name, g in groups.items():
    check([int(r["rep"]) for r in g] == list(range(3)))
    times = [
        1000
        * (
            prep[name, r["rep"]]
            + sum(float(r[k]) for k in ("client", "servers", "collector"))
        )
        for r in g
    ]
    r = g[0]
    table.append(
        f"| {name} | {r['n']} | {fmt(times)} | {r['upload_bytes']} | {r['exchange_bytes']} | {r['output_bytes']} |"
    )
table += [
    "",
    "Count and Sum suffixes denote Q1, Q2 or Q4. Histogram and SumVec suffixes count eligible cells. Each Histogram also includes one other bucket.",
    "",
    "## What a later policy change costs",
    "",
    "Starting with just Q1, a fresh Q2 submission adds 800,000 input bytes for patient Count or 1,536 bytes for four hospital Sum reports. Starting with four age bands already covers Q1–Q3. To add Q4, request a fresh Q4 count or sum. With eight cells from the start, all four answers are available locally. Those cells expose more detailed statistics than a single released count.",
    "",
    "The aggregate of 223 alone cannot determine the count of 254. The missing 31 people aged 56–60 are included in Q2. A further 71 people meet the higher income cutoff. Retaining encrypted attributes allowed the evaluator to recompute each answer without clients and without first releasing the eight-cell table. Releasing related answers still reveals differences.",
]
Path("results.md").write_text("\n".join(table) + "\n")
