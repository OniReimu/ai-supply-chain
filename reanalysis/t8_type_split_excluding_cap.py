"""Per-type RQ3 pair shares, including and excluding card-cap repositories.

Reads the included labels and the local results.json produced by the card-cap analysis.
"""
import collections, csv, json
from pathlib import Path

AR = Path(__file__).resolve().parent.parent / "data/h3_card_code_divergence/full"
R = Path(__file__).with_name("results.json")
res = json.loads(R.read_text())
cap = {x.split(" (")[0] for x in res["T3"]["exclude_at_cap_per_class"]["flagged_repos"]}
types = {r["full_name"]: r["type"] for r in csv.DictReader(open(AR / "sample_91.csv"))}
labels = list(csv.DictReader(open(AR / "labels_final.csv")))
out = {"at_cap_repos_by_type": dict(collections.Counter(types[n] for n in cap)), "by_type": {}}
for t in sorted({l["repo_type"] for l in labels}):
    a = [l for l in labels if l["repo_type"] == t]
    b = [l for l in a if l["repo_full_name"] not in cap]
    share = lambda X, p: round(sum(l["sub_label"].startswith(p) for l in X) / len(X), 4)
    out["by_type"][t] = {"pairs": len(a), "code_only": share(a, "code_only"), "card_only": share(a, "card_only"),
                         "pairs_excl_cap": len(b), "code_only_excl_cap": share(b, "code_only"),
                         "card_only_excl_cap": share(b, "card_only")}
res["T8"] = out
R.write_text(json.dumps(res, indent=2) + "\n")
print(json.dumps(out, indent=2))
