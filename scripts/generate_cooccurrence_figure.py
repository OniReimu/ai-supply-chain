#!/usr/bin/env python3
"""H1 artifact-class co-occurrence LIFT heatmap (true K x K class matrix).

Cell (i,j) = P(class_i AND class_j) / (P(i) P(j)); >1 means co-occur above chance.
Diagonal masked (a class always co-occurs with itself; showing it would restate
prevalence, which lives in Fig. 3 / Table II at the headline n=803 sample).
Built on the card-enriched Tier-B subset (cards require HF enrichment), so this
figure reports COUPLING (a ratio), never prevalence, and contradicts no headline.
One file = one figure; no in-figure title.
"""
import json, csv
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PALETTE = {"cream": "#FDE8D5", "tan_mid": "#DDBEA9", "tan_dark": "#CB997E",
           "sage_light": "#B8B7A3", "sage_mid": "#A5A58D", "sage_dark": "#6B705C",
           "ink": "#2F312B", "grid": "#D7D6CC"}
CMAP = LinearSegmentedColormap.from_list(
    "earth", [PALETTE["cream"], PALETTE["tan_mid"], PALETTE["tan_dark"], PALETTE["sage_mid"], PALETTE["sage_dark"]])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 22, "figure.facecolor": "white",
                     "axes.facecolor": "white"})

AITYPES = {"train", "infer", "toolkit", "eval"}
# order: identity triad (model,dataset,card) | service | exec-context (runtime,workflow) | package
COLS = ["uses_models", "uses_datasets", "uses_cards", "uses_services", "uses_runtime", "uses_workflows", "uses_packages"]
LAB = ["model", "dataset", "card", "service", "runtime", "workflow", "package"]

typ = {}
with open(ROOT / "data/h1_repo_typing_v1/labels.csv") as f:
    for r in csv.DictReader(f):
        typ[r["full_name"]] = r["type"]
rows = []
with open(ROOT / "data/tier_b/derived_round12_full/repo_metrics.jsonl") as f:
    for line in f:
        r = json.loads(line)
        if typ.get(r.get("full_name")) in AITYPES:
            rows.append([bool(r.get(c, False)) for c in COLS])
M = np.array(rows); n = len(rows); K = len(COLS)
prev = M.mean(0)
lift = np.ones((K, K))
for i in range(K):
    for j in range(K):
        d = prev[i] * prev[j]
        lift[i, j] = (M[:, i] & M[:, j]).mean() / d if d > 0 else np.nan
masked = np.ma.array(lift, mask=np.eye(K, dtype=bool))

fig, ax = plt.subplots(figsize=(8.6, 7.0))
cmap = CMAP.copy(); cmap.set_bad(PALETTE["grid"])
im = ax.imshow(masked, cmap=cmap, vmin=0.6, vmax=4.6, aspect="equal")
for i in range(K):
    for j in range(K):
        if i == j:
            ax.text(j, i, "--", ha="center", va="center", color=PALETTE["ink"], fontsize=18)
        else:
            v = lift[i, j]
            ax.text(j, i, f"{v:.1f}", ha="center", va="center",
                    color="white" if v > 2.6 else PALETTE["ink"], fontsize=18)
ax.set_xticks(range(K)); ax.set_yticks(range(K))
ax.set_xticklabels(LAB, rotation=40, ha="right", fontsize=20)
ax.set_yticklabels(LAB, fontsize=20)
# divider lines after identity triad (idx 2) and after service (idx 3)
for p in (2.5, 3.5, 5.5):
    ax.axhline(p, color=PALETTE["ink"], lw=1.4); ax.axvline(p, color=PALETTE["ink"], lw=1.4)
cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.02)
cbar.set_label("co-occurrence lift", fontsize=20)
fig.tight_layout()
out = ROOT / "paper/figures/cooccurrence"; out.mkdir(parents=True, exist_ok=True)
fig.savefig(out / "figure.pdf", bbox_inches="tight", metadata={"CreationDate": None, "ModDate": None})
fig.savefig(out / "figure.png", dpi=150, bbox_inches="tight")
print(f"n={n}  saved {out}/figure.pdf")
print("identity triad lifts: model-dataset", round(lift[0,1],2), "model-card", round(lift[0,2],2), "dataset-card", round(lift[1,2],2))
print("service decoupled: service-model", round(lift[3,0],2), "service-card", round(lift[3,2],2))
