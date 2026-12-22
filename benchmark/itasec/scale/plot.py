"""Optional figure for the archived results (matplotlib 3.10.8)."""

import csv
import sys
from pathlib import Path

import matplotlib.pyplot as plt

folder = Path(sys.argv[1] if len(sys.argv) > 1 else "data")
with (folder / "summary.csv").open() as f:
    data = list(csv.DictReader(f))

fig, panels = plt.subplots(2, 2, figsize=(11, 7.5), sharex=True, sharey=True)
fig.subplots_adjust(
    left=0.085, right=0.97, top=0.79, bottom=0.15, hspace=0.32, wspace=0.10
)
fig.text(
    0.06,
    0.93,
    "How BFV evaluator time scales with batch size",
    fontsize=20,
    weight="bold",
    color="#162f42",
)
fig.text(
    0.06,
    0.885,
    "Mean seconds per batch, including server-side packing. Bars show one sample standard deviation.",
    fontsize=11,
)
for ax, task in zip(panels.flat, ["Count", "Sum", "SumVec", "Histogram"]):
    for mode, label, col, marker in [
        ("plain", "Unvalidated", "#637789", "s"),
        ("det", "Deterministic", "#007569", "o"),
        ("rand", "Randomised", "#c25417", "^"),
    ]:
        rows = [r for r in data if r["task"] == task and r["mode"] == mode]
        ax.errorbar(
            range(5),
            [float(r["eval_s_mean"]) for r in rows],
            yerr=[float(r["eval_s_sd"]) for r in rows],
            color=col,
            fmt=marker + "-",
            label=label,
            capsize=4,
            lw=2,
            elinewidth=1.2,
        )
    ax.set_xticks(range(5), ["8", "16", "32", "64", "128"])
    ax.set_title(task, loc="left", weight="bold", color="#162f42")
    ax.set_ylim(bottom=0)
    ax.grid(axis="y", color="#dee6ed")
    ax.set_axisbelow(True)
    ax.spines[["top", "left", "right"]].set_visible(False)
    ax.tick_params(length=0, pad=6)
    if ax in panels[:, 0]:
        ax.set_ylabel("Seconds")
    if ax in panels[1]:
        ax.set_xlabel("Reports per batch")
panels[0, 0].set_ylim(
    0, 1.08 * max(float(r["eval_s_mean"]) + float(r["eval_s_sd"]) for r in data)
)
fig.legend(
    *panels[0, 0].get_legend_handles_labels(),
    ncol=3,
    loc="upper left",
    bbox_to_anchor=(0.05, 0.877),
    frameon=False,
)
fig.text(
    0.06,
    0.028,
    "Three passes per task on a shared two-CPU host. Each step on the horizontal axis doubles the batch size.",
    fontsize=10,
    color="#415467",
)
fig.savefig(folder / "scaling.png", dpi=150)
