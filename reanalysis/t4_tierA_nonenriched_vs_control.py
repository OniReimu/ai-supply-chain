"""RQ1 breadth-corpus and enriched-corpus contrasts against non-AI controls.

Reads projected Tier-A metrics, control metrics, and collection configurations,
plus the included Tier-B metrics, typing labels, and control summary.
Control selection preserves cohort priority and star ordering."""
import csv
import json
from pathlib import Path
from collections import Counter

from scipy.stats import fisher_exact

from _common import AR, rel, save, wilson

INPUTS = AR / "data/reanalysis_inputs"
TA = INPUTS / "tier_a_metrics.jsonl"
TB = AR / "data/tier_b/derived_round12_full/repo_metrics.jsonl"
CONFIGS = INPUTS / "collection_configs.jsonl"
LAB = AR / "data/h1_repo_typing_v1/labels.csv"
NC = INPUTS / "control_metrics.jsonl"
PUB = AR / "data/non_ai_control/ai_vs_generic_n100.json"

rd = lambda p: [json.loads(l) for l in open(p)]
A, B = rd(TA), rd(TB)
an, bn = {r["full_name"] for r in A}, {r["full_name"] for r in B}
low = lambda s: {x.lower() for x in s}


config_rows = rd(CONFIGS)
control_rows = rd(NC)


def cfgs(group):
    c = Counter()
    for r in config_rows:
        if r["group"] != group:
            continue
        cc = r["collection_config"]
        c["missing_collection_config" if cc is None else
          f"source_file_limit={cc.get('source_file_limit')},hf_item_limit={cc.get('hf_item_limit')},hf_mode={cc.get('hf_enrichment_mode')}"] += 1
    return dict(c)


# ---- control, rebuilt exactly as analyze_non_ai_control_n100.py:117-145 ----
EXCLUDE = {"PaddlePaddle/PaddleDetection"}
ctrl, tier_of = {}, {}
for sub in ("manual30", "expansion70"):
    for r in (row for row in control_rows if row["group"] == sub):
        if r["full_name"] not in EXCLUDE and r["full_name"] not in ctrl:
            ctrl[r["full_name"]] = r
            tier_of[r["full_name"]] = sub
coarse = sorted((r for r in (row for row in control_rows if row["group"] == "coarse") if r["full_name"] not in EXCLUDE and r["full_name"] not in ctrl),
                key=lambda r: -(r.get("stargazers_count") or 0))
for r in coarse[: max(0, 100 - len(ctrl))]:
    ctrl[r["full_name"]] = r
    tier_of[r["full_name"]] = "coarse"
C = list(ctrl.values())

CLASSES = ["packages", "models", "datasets", "services", "runtime", "workflows", "cards"]
pub = json.load(open(PUB))["per_class"]
rate = lambda rows, c: sum(bool(r.get(f"uses_{c}", False)) for r in rows)

# reproduce control k
ctrl_repro = {c: {"rebuilt_k": rate(C, c), "published_k": pub[c]["non_ai"]["k"], "n": len(C)} for c in CLASSES}

typ = {r["full_name"]: r["type"] for r in csv.DictReader(open(LAB))}
A_only = [r for r in A if r["full_name"] not in bn]
A_in_B = [r for r in A if r["full_name"] in bn]


def contrast(rows, label):
    out = {"n": len(rows)}
    for c in CLASSES:
        k1, n1, k0, n0 = rate(rows, c), len(rows), rate(C, c), len(C)
        _, p = fisher_exact([[k1, n1 - k1], [k0, n0 - k0]])
        out[c] = {"k": k1, "rate": round(k1 / n1, 4), "wilson": wilson(k1, n1),
                  "control_k": k0, "control_rate": round(k0 / n0, 4),
                  "diff_pp": round(100 * (k1 / n1 - k0 / n0), 1), "fisher_p": float(f"{p:.3g}")}
    out["label"] = label
    return out


# Tier-B AI-typed under its own (Tier-B 60/10 enriched) collection, for side-by-side
B_ai = [r for r in B if typ.get(r["full_name"]) in {"train", "infer", "toolkit", "eval"}]

save("T4", {
    "inputs": [rel(TA), rel(TB), rel(CONFIGS), rel(LAB),
               rel(NC), rel(PUB)],
    "tier_a_file_used": rel(TA),
    "tier_a_file_choice_reason": "complete breadth-corpus metrics",
    "membership": {
        "tier_a_n": len(an), "tier_b_n": len(bn),
        "tier_b_subset_of_tier_a": bn <= an, "tier_b_minus_tier_a": sorted(bn - an),
        "case_insensitive_subset": low(bn) <= low(an),
        "union_n": len(an | bn), "tier_a_not_in_tier_b_n": len(A_only),
    },
    "collection_configs": {"tier_a_raw": cfgs("tier_a"), "tier_b_raw": cfgs("tier_b"),
                           "control_manual30_raw": cfgs("manual30"),
                           "control_expansion70_raw": cfgs("expansion70"),
                           "control_coarse_raw": cfgs("coarse"),
                           "control_rows_scan_modes": dict(Counter(f"{r.get('collection_source_scan_mode')}/{r.get('collection_hf_enrichment_mode')}" for r in C))},
    "manuscript_cap_claim": "collection limits are recorded per repository",
    "tier_a_uses_cards_true": rate(A, "cards"),
    "control_rebuild": {"n": len(C), "by_source": dict(Counter(tier_of.values())), "per_class": ctrl_repro,
                        "matches_published": all(v["rebuilt_k"] == v["published_k"] for v in ctrl_repro.values())},
    "tier_a_not_in_tier_b_vs_control": contrast(A_only, "Tier A (40/20, HF skipped) repos not in Tier B; not H1-typed (no labels exist for them)"),
    "tier_a_rows_of_tier_b_repos_vs_control": contrast(A_in_B, "Tier A collection of the 1,000 Tier-B repos (same 40/20 skipped config)"),
    "tier_b_ai_typed_vs_control": contrast(B_ai, "Tier B AI-typed (paper's n=803), 60/10 enriched"),
})
d = json.load(open(Path(__file__).with_name("results.json")))["T4"]
print(json.dumps({k: d[k] for k in ("membership", "collection_configs", "control_rebuild", "tier_a_uses_cards_true")}, indent=1))
for key in ("tier_a_not_in_tier_b_vs_control", "tier_a_rows_of_tier_b_repos_vs_control", "tier_b_ai_typed_vs_control"):
    print(key, d[key]["n"], {c: (d[key][c]["rate"], d[key][c]["control_rate"], d[key][c]["fisher_p"]) for c in CLASSES})
