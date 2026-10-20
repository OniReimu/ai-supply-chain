"""RQ3 divergence excluding repositories at the per-class card cap.

Reads included labels, Tier-B metrics, and projected collection configurations.
A repository reaches the cap when its retained model-card or dataset-card count
equals its stored hf_item_limit."""
import csv
import json
from collections import Counter, defaultdict

from _common import AR, rel, save

LABELS = AR / "data/h3_card_code_divergence/full/labels_final.csv"
METRICS = AR / "data/tier_b/derived_round12_full/repo_metrics.jsonl"
RAW = AR / "data/reanalysis_inputs/collection_configs.jsonl"
CONFIGS = {r["slug"]: r["collection_config"] for r in map(json.loads, RAW.read_text().splitlines())
           if r["group"] == "tier_b"}

L = list(csv.DictReader(open(LABELS)))
M = {json.loads(l)["full_name"]: json.loads(l) for l in open(METRICS)}
repos = sorted({r["repo_full_name"] for r in L})

info, missing = {}, []
for k in repos:
    m = M.get(k)
    slug = k.replace("/", "__")
    if m is None or slug not in CONFIGS:
        missing.append(k)
        continue
    cfg = CONFIGS[slug]
    lim = cfg.get("hf_item_limit")
    mc, dc = m["model_card_count"], m["dataset_card_count"]
    info[k] = {
        "hf_item_limit": lim, "source_file_limit": cfg.get("source_file_limit"),
        "model_card_count": mc, "dataset_card_count": dc,
        "model_ids_count": m["model_ids_count"], "dataset_ids_count": m["dataset_ids_count"],
        "at_cap_per_class": lim is not None and (mc == lim or dc == lim),
        "total_cards_eq_10": mc + dc == 10,
        "ids_exceed_limit": lim is not None and (m["model_ids_count"] > lim or m["dataset_ids_count"] > lim),
    }


def summarize(keep):
    rows = [r for r in L if r["repo_full_name"] in keep]
    n = len(rows)
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        by[r["repo_full_name"]][0] += 1
        by[r["repo_full_name"]][1] += r["label"] in ("missing", "ambiguous")
    sub = Counter(r["sub_label"] for r in rows)
    div = sum(r["label"] in ("missing", "ambiguous") for r in rows)
    under = sub.get("code_only", 0)
    unres = sub.get("card_only_orphan", 0) + sub.get("code_only_orphan", 0)
    return {
        "repos": len(by), "pairs": n, "divergent": div,
        "pair_divergence": round(div / n, 4) if n else None,
        "repo_mean_divergence": round(sum(d / a for a, d in by.values()) / len(by), 4) if by else None,
        "under_declaration": under, "under_declaration_share": round(under / n, 4) if n else None,
        "code_only_plus_orphan": under + sub.get("code_only_orphan", 0),
        "unresolvable": unres, "over_declaration": sub.get("card_only", 0),
        "audit_critical": under + unres, "audit_critical_share": round((under + unres) / n, 4) if n else None,
    }


all_r = set(info)
out = {
    "inputs": [rel(LABELS), rel(METRICS), rel(RAW)],
    "repos_without_metrics_or_raw": missing,
    "hf_item_limit_values_in_sample": dict(Counter(str(v["hf_item_limit"]) for v in info.values())),
    "all_91": summarize(all_r),
}
for name, flag in (("at_cap_per_class", "at_cap_per_class"), ("total_cards_eq_10", "total_cards_eq_10"),
                   ("ids_exceed_limit", "ids_exceed_limit")):
    capped = sorted(k for k in all_r if info[k][flag])
    out[f"exclude_{name}"] = {
        "n_repos_flagged": len(capped),
        "flagged_repos": [f"{k} (m{info[k]['model_card_count']}/{info[k]['model_ids_count']}, d{info[k]['dataset_card_count']}/{info[k]['dataset_ids_count']}, lim {info[k]['hf_item_limit']})" for k in capped],
        "flagged_only": summarize(set(capped)),
        "remaining": summarize(all_r - set(capped)),
    }
out["definitions"] = {
    "at_cap_per_class": "model_card_count == hf_item_limit OR dataset_card_count == hf_item_limit (primary)",
    "total_cards_eq_10": "model_card_count + dataset_card_count == 10",
    "ids_exceed_limit": "code-side model_ids_count or dataset_ids_count > hf_item_limit (truncation certainly occurred)",
    "flag string": "m<model cards>/<model ids>, d<dataset cards>/<dataset ids>",
}
save("T3", out)
print(json.dumps(out, indent=1))
