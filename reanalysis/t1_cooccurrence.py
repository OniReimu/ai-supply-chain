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

AITYPES = {"train", "infer", "toolkit", "eval"}  # labels.csv vocabulary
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
out = Path(__file__).resolve().parent  # reanalysis: output path
fig.savefig(out / "cooccurrence_fixed.pdf", bbox_inches="tight", metadata={"CreationDate": None, "ModDate": None})
print(f"n={n}  saved {out}/cooccurrence_fixed.pdf")
print("identity triad lifts: model-dataset", round(lift[0,1],2), "model-card", round(lift[0,2],2), "dataset-card", round(lift[1,2],2))
print("service decoupled: service-model", round(lift[3,0],2), "service-card", round(lift[3,2],2))

# ---- reanalysis additions: record numbers (does not change the figure) ----
import sys; sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import save, rel
from collections import Counter
types_in = Counter(typ.get(json.loads(l).get("full_name")) for l in open(ROOT / "data/tier_b/derived_round12_full/repo_metrics.jsonl"))
label_subset = [t for t in ("training", "inference", "toolkit", "evaluation") if t in set(typ.values())]
save("T1", {
  "inputs": [rel(ROOT / "data/h1_repo_typing_v1/labels.csv"), rel(ROOT / "data/tier_b/derived_round12_full/repo_metrics.jsonl")],
  "n_ai_typed": int(n),
  "type_counts_among_repo_metrics": {str(k): v for k, v in types_in.items()},
  "original_script_labels_present_in_labels_csv": label_subset,
  "classes": LAB,
  "prevalence": {LAB[i]: round(float(prev[i]), 4) for i in range(K)},
  "counts": {LAB[i]: int(M[:, i].sum()) for i in range(K)},
  "lift_matrix": {LAB[i]: {LAB[j]: (None if np.isnan(lift[i, j]) else round(float(lift[i, j]), 3)) for j in range(K)} for i in range(K)},
  "key_lifts": {"model-dataset": round(float(lift[0,1]),3), "model-card": round(float(lift[0,2]),3), "dataset-card": round(float(lift[1,2]),3),
                "service-model": round(float(lift[3,0]),3), "service-dataset": round(float(lift[3,1]),3), "service-card": round(float(lift[3,2]),3),
                "service-runtime": round(float(lift[3,4]),3), "service-workflow": round(float(lift[3,5]),3), "service-package": round(float(lift[3,6]),3)},
  "max_offdiag_lift": round(float(np.nanmax(np.where(np.eye(K, dtype=bool), np.nan, lift))), 3),
  "figure": "reanalysis/cooccurrence_fixed.pdf (colour scale vmin=0.6, vmax=4.6 kept from original)",
})

# Construct check and toolkit-only comparison.
_rows = [json.loads(l) for l in open(ROOT / "data/tier_b/derived_round12_full/repo_metrics.jsonl")]
_names = {r["full_name"] for r in _rows}
_A = [r for r in _rows if typ.get(r["full_name"]) in AITYPES]
_b = lambda r, c: bool(r.get(c, False))
construct = {
  "model_without_card": sum(_b(r, "uses_models") and not _b(r, "uses_cards") for r in _A),
  "dataset_without_card": sum(_b(r, "uses_datasets") and not _b(r, "uses_cards") for r in _A),
  "card_without_model_or_dataset": sum(_b(r, "uses_cards") and not (_b(r, "uses_models") or _b(r, "uses_datasets")) for r in _A),
  "uses_cards_equals_models_or_datasets_for_all": all(_b(r, "uses_cards") == (_b(r, "uses_models") or _b(r, "uses_datasets")) for r in _A),
  "note": "model-card and dataset-card lift = 1/P(card) = %.3f exactly, because model and dataset are subsets of card" % (1 / prev[2]),
}
unjoined = [k for k, v in typ.items() if v in AITYPES and k not in _names]
def _lift_on(rs):
    MM = np.array([[_b(r, c) for c in COLS] for r in rs]); pp = MM.mean(0)
    return {f"{LAB[i]}-{LAB[j]}": round(float((MM[:, i] & MM[:, j]).mean() / (pp[i] * pp[j])), 3)
            for i in range(4) for j in range(i + 1, 4)}, len(rs)
_tk, _ntk = _lift_on([r for r in _rows if typ.get(r["full_name"]) == "toolkit"])
_d = json.loads((Path(__file__).resolve().parent / "results.json").read_text())["T1"]
_d.update({"construct_check": construct,
           "ai_typed_in_labels": sum(v in AITYPES for v in typ.values()),
           "ai_typed_labels_not_joined_to_repo_metrics": unjoined,
           "repo_metrics_names_not_in_labels": sorted(n for n in _names if n not in typ),
           "published_buggy_reproduction_toolkit_only": {"n": _ntk, "lifts": _tk}})
save("T1", _d)
