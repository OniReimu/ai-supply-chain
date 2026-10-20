"""RQ3 divergence with repository-cluster inference.

Inputs: data/h3_card_code_divergence/full/{labels_final.csv,pairs.jsonl,sample_91.csv}.
Outputs: repository-weighted rates, cluster intervals, and concentration sensitivity."""
import csv
import json
from collections import Counter, defaultdict

import numpy as np

from _common import AR, NBOOT, SEED, rel, save, wilson

H3 = AR / "data/h3_card_code_divergence/full"
LABELS, PAIRS, SAMPLE = H3 / "labels_final.csv", H3 / "pairs.jsonl", H3 / "sample_91.csv"

L = list(csv.DictReader(open(LABELS)))
P = [json.loads(l) for l in open(PAIRS)]
S = list(csv.DictReader(open(SAMPLE)))
DIV = {"missing", "ambiguous"}
UNDER = {"code_only"}
UNRES = {"card_only_orphan", "code_only_orphan"}
OVER = {"card_only"}

n = len(L)
div = sum(r["label"] in DIV for r in L)
sub = Counter(r["sub_label"] for r in L)
under = sum(r["sub_label"] in UNDER for r in L)
unres = sum(r["sub_label"] in UNRES for r in L)
over = sum(r["sub_label"] in OVER for r in L)
crit = under + unres
card_only_side = sum(r["on_card_side"] == "True" and r["on_code_side"] == "False" for r in L)
code_only_side = sum(r["on_card_side"] == "False" and r["on_code_side"] == "True" for r in L)

# per repository arrays
by = defaultdict(lambda: [0, 0, 0])  # pairs, divergent, audit-critical
for r in L:
    b = by[r["repo_full_name"]]
    b[0] += 1
    b[1] += r["label"] in DIV
    b[2] += r["sub_label"] in (UNDER | UNRES)
repos = sorted(by)
A = np.array([by[k] for k in repos], dtype=float)
npairs, ndiv, ncrit = A[:, 0], A[:, 1], A[:, 2]


def stats(idx):
    a, d, c = npairs[idx], ndiv[idx], ncrit[idx]
    return (d.sum() / a.sum(), (d / a).mean(), c.sum() / a.sum(), (c / a).mean(), (d > 0).mean())


point = stats(np.arange(len(repos)))
rng = np.random.default_rng(SEED)
boot = np.array([stats(rng.integers(0, len(repos), len(repos))) for _ in range(NBOOT)])
ci = lambda j: [round(float(np.percentile(boot[:, j], 2.5)), 4), round(float(np.percentile(boot[:, j], 97.5)), 4)]

order = sorted(range(len(repos)), key=lambda i: (-npairs[i], repos[i]))
leave = {}
for k in (1, 3, 5, 10):
    keep = np.array(sorted(order[k:]))
    leave[f"leave_top_{k}"] = {
        "dropped": [f"{repos[i]} ({int(npairs[i])})" for i in order[:k]],
        "pairs_kept": int(npairs[keep].sum()),
        "divergent_kept": int(ndiv[keep].sum()),
        "pair_pooled_divergence": round(float(ndiv[keep].sum() / npairs[keep].sum()), 4),
        "repo_mean_divergence": round(float((ndiv[keep] / npairs[keep]).mean()), 4),
        "audit_critical_pooled": round(float(ncrit[keep].sum() / npairs[keep].sum()), 4),
        "repos_tied_at_kth_count": int((npairs == npairs[order[k - 1]]).sum()),
        "tie_break": "pair count desc, then repo name asc",
    }

# unique-artifact unit as implemented in anonymous_release/scripts/generate_h3_tables.py:78-84
art = defaultdict(lambda: [False, False])
for p in P:
    a = art[(p["canonical_id"], p["artifact_type"])]
    a[0] |= p["on_card_side"]
    a[1] |= p["on_code_side"]
art_div = sum(not (c and d) for c, d in art.values())
# within-repo-only artifact unit (no cross-repository OR): equals pair unit by construction
save("T2", {
    "inputs": [rel(LABELS), rel(PAIRS), rel(SAMPLE)],
    "definitions": {
        "divergent": "label in {missing, ambiguous} (as generate_h3_tables.py)",
        "under_declaration": "sub_label == code_only",
        "unresolvable": "sub_label in {card_only_orphan, code_only_orphan}",
        "over_declaration": "sub_label == card_only",
        "audit_critical": "under_declaration + unresolvable",
        "cluster_bootstrap": f"resample the {len(repos)} repositories with replacement, {NBOOT} replicates, seed {SEED}, percentile 95% CI",
    },
    "reproduction": {
        "pairs": n, "divergent": div, "divergence_rate": round(div / n, 4), "wilson_pair_ci": wilson(div, n),
        "label_counts": dict(Counter(r["label"] for r in L)), "sub_label_counts": dict(sub),
        "under_declaration": under, "unresolvable": unres, "over_declaration": over,
        "config_driven_counted_as_divergent": sub.get("config_driven", 0),
        "audit_critical": crit, "audit_critical_share": round(crit / n, 4),
        "card_only_presence": card_only_side, "code_only_presence": code_only_side,
        "agree": n - div,
    },
    "repositories_in_sample_91": len(S),
    "repositories_contributing_pairs": len(repos),
    "pairs_per_repo": {"median": float(np.median(npairs)), "max": int(npairs.max()),
                       "top5": [f"{repos[i]} ({int(npairs[i])})" for i in order[:5]],
                       "top3_share": round(float(npairs[order[:3]].sum() / n), 4),
                       "top10_share": round(float(npairs[order[:10]].sum() / n), 4)},
    "pair_pooled_divergence": {"point": round(point[0], 4), "cluster_ci95": ci(0)},
    "repo_mean_divergence": {"point": round(point[1], 4), "cluster_ci95": ci(1)},
    "audit_critical_pair_pooled": {"point": round(point[2], 4), "cluster_ci95": ci(2)},
    "audit_critical_repo_mean": {"point": round(point[3], 4), "cluster_ci95": ci(3)},
    "repo_any_divergence": {"k": int((ndiv > 0).sum()), "n": len(repos), "point": round(point[4], 4), "cluster_ci95": ci(4),
                            "note": "this is the definition that reproduces the manuscript's 'repository 72.5%'"},
    "leave_top_k": leave,
    "unique_artifact_unit_as_implemented": {
        "artifacts": len(art), "divergent": art_div, "rate": round(art_div / len(art), 4),
        "note": "generate_h3_tables.py ORs card-side and code-side presence across repositories: an artifact on a card in repo A and in code of repo B counts as agreement",
    },
})
print(json.dumps(json.load(open(__file__.replace("t2_rq3_clustering.py", "results.json")))["T2"], indent=1)[:4000])
