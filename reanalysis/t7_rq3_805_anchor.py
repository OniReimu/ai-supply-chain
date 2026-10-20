"""RQ3 automated ecosystem measurement from per-repository counts.

Reads the projected ecosystem rows and summary, and the included alias map.
The alias map describes identifiers in the labelled card-code sample."""
import json
from pathlib import Path
from collections import Counter

from _common import AR, rel, save, wilson

EW = AR / "data/reanalysis_inputs"
ROWS, SUMM = EW / "ecosystem_rows.jsonl", EW / "ecosystem_summary.jsonl"
ALIAS = AR / "data/h3_card_code_divergence/full/alias_map.jsonl"

R = [json.loads(l) for l in open(ROWS)]
S = json.loads(SUMM.read_text())
A = [json.loads(l) for l in open(ALIAS)]
tot = sum(r["total_pairs"] for r in R)
dv = sum(r["divergent_pairs"] for r in R)
ne = [r for r in R if r["total_pairs"] > 0]
both_sides = [r for r in R if r["card_artifacts"] > 0 and r["code_artifacts"] > 0]
consistent = all(r["both"] + r["card_only"] + r["code_only"] == r["total_pairs"] and r["card_only"] + r["code_only"] == r["divergent_pairs"] for r in R)
by_type = {}
for t in sorted({r["type"] for r in R}):
    rs = [r for r in R if r["type"] == t]
    nn = [r for r in rs if r["total_pairs"] > 0]
    by_type[t] = {"repos": len(rs), "nonempty": len(nn), "pairs": sum(r["total_pairs"] for r in rs),
                  "pair_rate": round(sum(r["divergent_pairs"] for r in rs) / max(1, sum(r["total_pairs"] for r in rs)), 4),
                  "equal_repo_rate_nonempty": round(sum(r["divergent_pairs"] / r["total_pairs"] for r in nn) / len(nn), 4) if nn else None}
save("T7", {
    "inputs": [rel(ROWS), rel(SUMM), rel(ALIAS)],
    "generating_script_found": False,
    "repos": len(R), "type_counts": dict(Counter(r["type"] for r in R)),
    "rows_internally_consistent": consistent,
    "pairs": tot, "divergent": dv, "pair_rate": round(dv / tot, 4), "pair_wilson95": wilson(dv, tot),
    "published_summary": {"total_pairs": S["total_pairs"], "divergence_rate": round(S["overall"]["divergence_rate"], 4), "overall": S["overall"]},
    "card_only": sum(r["card_only"] for r in R), "code_only": sum(r["code_only"] for r in R), "both": sum(r["both"] for r in R),
    "repos_with_any_pair": len(ne),
    "repos_with_both_card_and_code_ids": len(both_sides),
    "equal_repo_rate_nonempty": round(sum(r["divergent_pairs"] / r["total_pairs"] for r in ne) / len(ne), 4),
    "any_divergence_nonempty": {"k": sum(r["divergent_pairs"] > 0 for r in ne), "n": len(ne),
                                "rate": round(sum(r["divergent_pairs"] > 0 for r in ne) / len(ne), 4)},
    "any_divergence_all_805": round(sum(r["divergent_pairs"] > 0 for r in R) / len(R), 4),
    "max_pairs_repo": max((r["total_pairs"], r["full_name"]) for r in R),
    "by_type": by_type,
    "unresolved_176_of_736_source": {"file": rel(ALIAS), "rows": len(A),
                                     "resolution_confidence": dict(Counter(a["resolution_confidence"] for a in A)),
                                     "note": "alias_map covers the n=91 sample's identifiers, not the 805-repo corpus"},
})
print(json.dumps(json.load(open(Path(__file__).with_name("results.json")))["T7"], indent=1))
