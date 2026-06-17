#!/usr/bin/env python3
"""
H3 divergence mechanism + alias/canonicalization sensitivity analysis.

Answers internal-review items R3 (Q3/W-T1: is divergence a static-analysis
artifact of missed dynamic/config-driven loading?) and R4 (Q4/W-T2: how
sensitive is divergence to alias hop-depth and canonicalization?).

Inputs (existing, from the H3 pipeline):
  data/h3_card_code_divergence/full/labels_final.csv
  data/h3_card_code_divergence/full/pairs.jsonl
  data/h3_card_code_divergence/full/alias_map.jsonl

Output:
  data/h3_card_code_divergence/full/divergence_mechanism.json

No new data collection; pure re-analysis of the labelled n=91 sample.
"""
import json, csv, collections
from pathlib import Path

# Anchor to the repo, not the CWD, so the result is reproducible from anywhere.
BASE = Path(__file__).resolve().parent.parent / "data/h3_card_code_divergence/full"


def main():
    rows = list(csv.DictReader(open(BASE / "labels_final.csv")))
    pairs = [json.loads(l) for l in open(BASE / "pairs.jsonl")]
    N = len(rows)

    # --- R3: mechanism decomposition of the divergent (missing) pairs ---
    sub = collections.Counter(r["sub_label"] for r in rows if r["label"] == "missing")
    mech = {
        "over_declaration": sub.get("card_only", 0),            # card declares, code unused
        "card_unresolvable": sub.get("card_only_orphan", 0),    # declared id dead on HF
        "under_declaration": sub.get("code_only", 0),           # code uses, card omits
        "code_unresolvable": sub.get("code_only_orphan", 0),
        "config_driven_indirection": sub.get("config_driven", 0),
    }
    diverge = sum(mech.values())
    # conservative-direction floor: even if every over-declaration pair were a
    # missed dynamic code-use (which would RECLASSIFY it to exact, i.e. agree),
    # the residual divergence floor is:
    floor = (diverge - mech["over_declaration"]) / N

    # --- R4: alias hop-depth sensitivity (recompute agreement per depth) ---
    # IMPORTANT: pairs.jsonl stores alias_chain as a sorted set-UNION of both
    # sides (build_h3_pairs.py:192), so it is NOT an ordered hop chain and must
    # not be truncated for a depth window. The ordered per-id chains live in
    # alias_map.jsonl (hop 0 = observed id, then BFS parents). A pair agrees via
    # alias at depth d iff some card-side and some code-side observed id reach a
    # common id within d hops of their own ordered chains. One-sided pairs (card
    # XOR code) have nothing to bridge and can only agree by raw id overlap.
    amap = {}
    for l in open(BASE / "alias_map.jsonl"):
        d = json.loads(l)
        amap[(d["observed_id"], d["artifact_type"])] = d["alias_chain"]

    def reach(raw_ids, a_type, dmax):
        s = set()
        for rid in raw_ids:
            chain = amap.get((rid, a_type), [rid])
            s.update(chain if dmax is None else chain[: dmax + 1])
        return s

    def agrees(p, dmax=None, ci=False):
        card_raw, code_raw = p["card_observed_ids"], p["code_observed_ids"]
        if not (card_raw and code_raw):
            return bool(set(card_raw) & set(code_raw))   # one-sided: only exact
        cs = reach(card_raw, p["artifact_type"], dmax)
        ds = reach(code_raw, p["artifact_type"], dmax)
        if ci:
            cs, ds = {x.lower() for x in cs}, {x.lower() for x in ds}
        return bool(cs & ds)                             # bridge within depth d

    depth_sweep = {
        d: round(100 * (N - sum(agrees(p, dmax=d) for p in pairs)) / N, 1)
        for d in (0, 1, 2, 3)
    }
    ci_rate = round(100 * (N - sum(agrees(p, ci=True) for p in pairs)) / N, 1)

    out = {
        "n_pairs": N,
        "n_diverge": diverge,
        "diverge_rate_pct": round(100 * diverge / N, 1),
        "mechanism": mech,
        "mechanism_pct": {k: round(100 * v / diverge, 1) for k, v in mech.items()},
        "config_driven_share_pct": round(100 * mech["config_driven_indirection"] / diverge, 2),
        "divergence_floor_if_all_overdecl_were_dynamic_pct": round(100 * floor, 1),
        "alias_depth_sweep_pct": depth_sweep,
        "case_insensitive_canonicalization_pct": ci_rate,
        "n_human_adjudicated": sum(1 for r in rows if "human_adjudicated" in r["reasons"]),
    }
    (BASE / "divergence_mechanism.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
