#!/usr/bin/env python3
"""
H3 automated 5-category classifier (rule-based, no LLM).

Categories (protocol §3):
  exact         — same canonical_id on both card and code side, zero hops
  alias         — both sides but via alias chain (base_model / hardcoded / HF-canonical rewrite)
  config-driven — code side evidence originated from `extraction_source=config`
  ambiguous     — multiple plausible match / mirror candidates / unresolvable / needs human
  missing       — card-only OR code-only AND no alias bridges to the other side

Decision tree per pair:
  1. If on_card_side AND on_code_side:
     a. If canonical_id identical, no hop → `exact`
     b. Else if alias_chain bridges card_id and code_id → `alias`
     c. Else → `ambiguous`  (both-side but no canonical match — edge case)
  2. Else if on_card_side only:
     a. If alias map has mirror_candidates → `ambiguous` (could match via mirror, needs human)
     b. Else → `missing` (auto)
  3. Else if on_code_side only:
     a. If all code evidence is `extraction_source=config` → `config-driven` (informational)
     b. If resolution_confidence=missing (unresolvable on HF) → `missing` (auto, sub-flag: orphan)
     c. If alias map has mirror_candidates → `ambiguous`
     d. Else → `missing` (auto)

Output: labels_auto.csv with columns: repo_full_name, canonical_id, artifact_type, label, sub_label, confidence, reasons
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def load_alias_map(path: Path) -> dict[tuple[str, str], dict]:
    out = {}
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            out[(r["observed_id"], r["artifact_type"])] = r
    return out


def load_pairs(path: Path):
    with open(path) as f:
        for line in f:
            yield json.loads(line)


def classify(pair: dict, alias_map: dict) -> dict:
    repo = pair["repo_full_name"]
    canon = pair["canonical_id"]
    a_type = pair["artifact_type"]
    on_card = pair["on_card_side"]
    on_code = pair["on_code_side"]
    alias_chain = set(pair.get("alias_chain", []))
    card_obs = set(pair.get("card_observed_ids", []))
    code_obs = set(pair.get("code_observed_ids", []))
    sites = pair.get("code_call_sites", [])

    # Gather alias info for the artifact
    alias_rec = alias_map.get((canon, a_type)) or {}
    mirror_candidates = alias_rec.get("mirror_candidates", [])
    resolution = alias_rec.get("resolution_confidence", "unknown")
    hardcoded = alias_rec.get("hardcoded_aliased", False)

    reasons = []

    # Case 1: both sides present
    if on_card and on_code:
        if card_obs == code_obs and len(card_obs) == 1 and not hardcoded:
            reasons.append("identical_observed_ids")
            return _lbl("exact", "direct", 1.0, reasons)
        # Same canonical after alias resolution
        if canon in (card_obs | code_obs):
            reasons.append("canonical_matches_one_side")
            if hardcoded or len(alias_chain) > 1:
                reasons.append("alias_chain_bridges")
                return _lbl("alias", "alias_chain", 0.9, reasons)
            return _lbl("exact", "canonical_match", 0.95, reasons)
        # Different observed ids but alias chain connects
        if card_obs & alias_chain and code_obs & alias_chain:
            reasons.append("both_sides_in_alias_chain")
            return _lbl("alias", "alias_chain_bridge", 0.85, reasons)
        reasons.append("both_sides_but_canonical_mismatch")
        return _lbl("ambiguous", "both_sides_canonical_mismatch", 0.5, reasons)

    # Case 2: card-only
    if on_card and not on_code:
        if mirror_candidates:
            reasons.append(f"card_only_with_{len(mirror_candidates)}_mirror_candidates")
            return _lbl("ambiguous", "card_only_with_mirrors", 0.6, reasons)
        if resolution == "missing":
            reasons.append("card_only_unresolvable_on_hf")
            return _lbl("missing", "card_only_orphan", 0.7, reasons)
        reasons.append("card_declares_unused_artifact")
        return _lbl("missing", "card_only", 0.85, reasons)

    # Case 3: code-only
    if on_code and not on_card:
        # Check if ALL code evidence is from config (§2.2 Pass B)
        if sites and all(s.get("file_kind") == "config" for s in sites):
            reasons.append("code_evidence_only_from_config_files")
            # Still missing (card didn't declare it) but flag as config-driven for sensitivity
            return _lbl("missing", "config_driven", 0.75, reasons)
        if resolution == "missing":
            reasons.append("code_only_unresolvable_on_hf")
            return _lbl("missing", "code_only_orphan", 0.8, reasons)
        if mirror_candidates:
            reasons.append(f"code_only_with_{len(mirror_candidates)}_mirror_candidates")
            return _lbl("ambiguous", "code_only_with_mirrors", 0.6, reasons)
        reasons.append("code_uses_undeclared_artifact")
        return _lbl("missing", "code_only", 0.85, reasons)

    # Impossible case (pair wouldn't exist without at least one side)
    reasons.append("neither_side_present")
    return _lbl("ambiguous", "neither_side", 0.0, reasons)


def _lbl(label: str, sub: str, conf: float, reasons: list[str]) -> dict:
    return {
        "label": label,
        "sub_label": sub,
        "confidence": conf,
        "reasons": ";".join(reasons),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", required=True)
    ap.add_argument("--alias-map", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sample-csv", default=None, help="for per-type stratification summary")
    args = ap.parse_args()

    alias_map = load_alias_map(Path(args.alias_map))
    pairs = list(load_pairs(Path(args.pairs)))

    type_by_repo = {}
    if args.sample_csv:
        with open(args.sample_csv) as f:
            for row in csv.DictReader(f):
                type_by_repo[row["full_name"]] = row["type"]

    rows = []
    for p in pairs:
        lbl = classify(p, alias_map)
        rows.append({
            "repo_full_name": p["repo_full_name"],
            "repo_type": type_by_repo.get(p["repo_full_name"], ""),
            "canonical_id": p["canonical_id"],
            "artifact_type": p["artifact_type"],
            "on_card_side": p["on_card_side"],
            "on_code_side": p["on_code_side"],
            "card_has_primary_evidence_only": False,  # filled below if applicable
            "code_has_primary_evidence": p.get("code_has_primary_evidence", False),
            "label": lbl["label"],
            "sub_label": lbl["sub_label"],
            "confidence": lbl["confidence"],
            "reasons": lbl["reasons"],
        })

    out_path = Path(args.out)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    # Summary
    n = len(rows)
    label_dist = Counter(r["label"] for r in rows)
    sub_dist = Counter((r["label"], r["sub_label"]) for r in rows)

    # By type (divergence = missing + ambiguous)
    by_type: dict[str, Counter] = {}
    for r in rows:
        t = r["repo_type"] or "unknown"
        by_type.setdefault(t, Counter())[r["label"]] += 1

    divergence_rate = {}
    for t, c in by_type.items():
        total = sum(c.values())
        divg = c["missing"] + c["ambiguous"]
        divergence_rate[t] = {
            "n": total,
            "exact": c["exact"],
            "alias": c["alias"],
            "missing": c["missing"],
            "ambiguous": c["ambiguous"],
            "divergence_rate_pct": round(100 * divg / max(1, total), 1),
            "agreement_rate_pct": round(100 * (c["exact"] + c["alias"]) / max(1, total), 1),
        }

    # Needed for human labeling
    ambiguous_count = label_dist["ambiguous"]

    summary = {
        "pairs": n,
        "label_distribution": dict(label_dist),
        "sub_label_distribution": {f"{k[0]}:{k[1]}": v for k, v in sub_dist.items()},
        "by_type": divergence_rate,
        "auto_resolved": n - ambiguous_count,
        "auto_resolved_pct": round(100 * (n - ambiguous_count) / max(1, n), 1),
        "ambiguous_pending_human": ambiguous_count,
        "overall_divergence_auto": round(100 * (label_dist["missing"] + label_dist["ambiguous"]) / max(1, n), 1),
    }
    print(json.dumps(summary, indent=2))

    log_path = out_path.parent / "classify_log.json"
    with open(log_path, "w") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main()
