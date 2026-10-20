"""H5 aggregator: pairwise Cohen κ, Fleiss 3-way κ, per-class extractor precision/recall
with Wilson 95% CIs, and adjudication-ready disagreement list.

Inputs:
  data/h5_extractor_precision/annotations/llm_{a,b,c}.json
  data/h5_extractor_precision/inputs/evidence.jsonl

Outputs:
  data/h5_extractor_precision/kappa_report.json
  data/h5_extractor_precision/precision_report.json
  data/h5_extractor_precision/disagreements.csv  (for AnnotatorC adjudication)
"""
from __future__ import annotations

import csv
import json
import math
from collections import Counter
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data" / "h5_extractor_precision"
ANNOT_DIR = DATA_DIR / "annotations"

LABELS = ["TRUE", "FALSE", "AMBIGUOUS"]
CLASSES = ["models", "datasets", "services", "runtime", "workflows"]


def wilson_ci(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def load_annotations(path: Path) -> dict[tuple[str, str], str]:
    """Return {(full_name, class_name): label}."""
    data = json.loads(path.read_text())
    out: dict[tuple[str, str], str] = {}
    for entry in data["annotations"]:
        fn = entry["full_name"]
        for klass, label in entry["verdicts"].items():
            label_up = label.upper().strip()
            if label_up not in LABELS:
                # Tolerate variants like "True"
                if label_up in {"T", "YES"}:
                    label_up = "TRUE"
                elif label_up in {"F", "NO"}:
                    label_up = "FALSE"
                else:
                    label_up = "AMBIGUOUS"
            out[(fn, klass)] = label_up
    return out


def cohen_kappa(a: list[str], b: list[str], categories: list[str]) -> tuple[float, float]:
    """Cohen κ on two annotator label lists; returns (kappa, raw_agreement)."""
    n = len(a)
    if n == 0:
        return (0.0, 0.0)
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    counts_a = Counter(a)
    counts_b = Counter(b)
    pe = sum((counts_a[c] / n) * (counts_b[c] / n) for c in categories)
    if pe == 1.0:
        return (1.0 if po == 1.0 else 0.0, po)
    kappa = (po - pe) / (1 - pe)
    return (kappa, po)


def fleiss_kappa(matrix: list[list[int]], n_raters: int) -> float:
    """matrix[i][j] = number of raters assigning subject i to category j; rows sum to n_raters."""
    N = len(matrix)
    if N == 0:
        return 0.0
    n = n_raters
    P_i = [(sum(row[j] * row[j] for j in range(len(row))) - n) / (n * (n - 1)) for row in matrix]
    P_bar = sum(P_i) / N
    p_j = [sum(row[j] for row in matrix) / (N * n) for j in range(len(matrix[0]))]
    P_e = sum(p ** 2 for p in p_j)
    if P_e == 1.0:
        return 1.0 if P_bar == 1.0 else 0.0
    return (P_bar - P_e) / (1 - P_e)


def majority_or_ambiguous(labels: list[str]) -> str:
    counts = Counter(labels)
    most_common, top = counts.most_common(1)[0]
    if top >= 2:
        return most_common
    return "TERMINAL_DISAGREE"


def collapse_label(label: str, ambiguous_as: str = "AMBIGUOUS") -> str:
    if ambiguous_as == "drop":
        return label  # caller filters
    return label


def main() -> None:
    a = load_annotations(ANNOT_DIR / "llm_a.json")
    b = load_annotations(ANNOT_DIR / "llm_b.json")
    c = load_annotations(ANNOT_DIR / "llm_c.json")

    keys = sorted(set(a) & set(b) & set(c))
    n_pairs = len(keys)
    print(f"Triangulated pairs: {n_pairs}")

    a_list = [a[k] for k in keys]
    b_list = [b[k] for k in keys]
    c_list = [c[k] for k in keys]

    # Pairwise Cohen κ on full 3-category space
    ka_b, po_ab = cohen_kappa(a_list, b_list, LABELS)
    ka_c, po_ac = cohen_kappa(a_list, c_list, LABELS)
    kb_c, po_bc = cohen_kappa(b_list, c_list, LABELS)

    # Fleiss κ
    matrix = []
    for k in keys:
        row = [0, 0, 0]
        for ann in (a, b, c):
            row[LABELS.index(ann[k])] += 1
        matrix.append(row)
    fleiss_3way = fleiss_kappa(matrix, n_raters=3)

    # 3-way agreement counts
    unanimous = sum(1 for k in keys if a[k] == b[k] == c[k])
    two_of_three = sum(1 for k in keys if len({a[k], b[k], c[k]}) == 2)
    terminal = sum(1 for k in keys if len({a[k], b[k], c[k]}) == 3)

    # Pairwise κ collapsing AMBIGUOUS to FALSE (precision-relevant view)
    def collapse(x: str) -> str:
        return "FALSE" if x == "AMBIGUOUS" else x
    a2 = [collapse(x) for x in a_list]
    b2 = [collapse(x) for x in b_list]
    c2 = [collapse(x) for x in c_list]
    ka_b_bin, _ = cohen_kappa(a2, b2, ["TRUE", "FALSE"])
    ka_c_bin, _ = cohen_kappa(a2, c2, ["TRUE", "FALSE"])
    kb_c_bin, _ = cohen_kappa(b2, c2, ["TRUE", "FALSE"])
    matrix_bin = []
    for k in keys:
        row = [0, 0]
        for ann in (a, b, c):
            row[0 if ann[k] == "TRUE" else 1] += 1
        matrix_bin.append(row)
    fleiss_bin = fleiss_kappa(matrix_bin, n_raters=3)

    kappa_report = {
        "n_keys": n_pairs,
        "n_subjects": n_pairs // len(CLASSES),
        "labels_3category": LABELS,
        "fleiss_3way_3cat": round(fleiss_3way, 4),
        "pairwise_cohen_3cat": {
            "A_B": {"kappa": round(ka_b, 4), "agreement": round(po_ab, 4)},
            "A_C": {"kappa": round(ka_c, 4), "agreement": round(po_ac, 4)},
            "B_C": {"kappa": round(kb_c, 4), "agreement": round(po_bc, 4)},
        },
        "agreement_distribution": {
            "unanimous": unanimous,
            "two_of_three": two_of_three,
            "all_disagree": terminal,
        },
        "labels_binary_collapse_ambig_to_false": ["TRUE", "FALSE"],
        "fleiss_3way_binary": round(fleiss_bin, 4),
        "pairwise_cohen_binary": {
            "A_B": round(ka_b_bin, 4),
            "A_C": round(ka_c_bin, 4),
            "B_C": round(kb_c_bin, 4),
        },
    }

    # Per-class breakdown
    per_class = {}
    for klass in CLASSES:
        ckeys = [k for k in keys if k[1] == klass]
        ca = [a[k] for k in ckeys]
        cb = [b[k] for k in ckeys]
        cc = [c[k] for k in ckeys]
        ck_ab, _ = cohen_kappa(ca, cb, LABELS)
        ck_ac, _ = cohen_kappa(ca, cc, LABELS)
        ck_bc, _ = cohen_kappa(cb, cc, LABELS)
        per_class[klass] = {
            "n": len(ckeys),
            "cohen_AB": round(ck_ab, 4),
            "cohen_AC": round(ck_ac, 4),
            "cohen_BC": round(ck_bc, 4),
        }
    kappa_report["per_class_pairwise"] = per_class

    # Adjudication consensus per (repo, class):
    # Use majority TRUE/FALSE among 3 annotators (collapsing AMBIGUOUS to FALSE for binary precision claim).
    consensus = {}
    for k in keys:
        vals = [a[k], b[k], c[k]]
        vals_bin = [collapse(v) for v in vals]
        counts = Counter(vals_bin)
        top_label, top_count = counts.most_common(1)[0]
        if top_count >= 2:
            consensus[k] = top_label
        else:
            consensus[k] = "TERMINAL_DISAGREE"

    # Load extractor flags for comparison with annotator labels
    evidence = []
    with (DATA_DIR / "inputs" / "evidence.jsonl").open() as fh:
        for line in fh:
            evidence.append(json.loads(line))
    extractor_flags = {}
    for row in evidence:
        sigs = row["extracted_signals"]
        for klass in CLASSES:
            extractor_flags[(row["full_name"], klass)] = sigs[klass][f"uses_{klass}"]

    # Per-class precision/recall vs consensus (binary)
    precision_report = {"by_class": {}}
    for klass in CLASSES:
        # tp = extractor=TRUE & consensus=TRUE
        # fp = extractor=TRUE & consensus=FALSE
        # fn = extractor=FALSE & consensus=TRUE
        # tn = extractor=FALSE & consensus=FALSE
        tp = fp = fn = tn = terminal_count = 0
        for (fn_, kl), ext in extractor_flags.items():
            if kl != klass:
                continue
            cons = consensus.get((fn_, klass))
            if cons == "TERMINAL_DISAGREE":
                terminal_count += 1
                continue
            cons_bool = cons == "TRUE"
            if ext and cons_bool:
                tp += 1
            elif ext and not cons_bool:
                fp += 1
            elif (not ext) and cons_bool:
                fn += 1
            else:
                tn += 1
        prec_n = tp + fp
        rec_n = tp + fn
        precision = (tp / prec_n) if prec_n else None
        recall = (tp / rec_n) if rec_n else None
        prec_lo, prec_hi = wilson_ci(tp, prec_n) if prec_n else (None, None)
        rec_lo, rec_hi = wilson_ci(tp, rec_n) if rec_n else (None, None)
        precision_report["by_class"][klass] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "terminal_disagreements": terminal_count,
            "extractor_true_count": prec_n,
            "consensus_true_count": rec_n,
            "precision": precision,
            "precision_wilson_lo": prec_lo,
            "precision_wilson_hi": prec_hi,
            "recall": recall,
            "recall_wilson_lo": rec_lo,
            "recall_wilson_hi": rec_hi,
        }

    # Aggregate precision over AI-identity classes (model+dataset+service)
    ai_classes = ["models", "datasets", "services"]
    tp_ai = sum(precision_report["by_class"][k]["tp"] for k in ai_classes)
    fp_ai = sum(precision_report["by_class"][k]["fp"] for k in ai_classes)
    fn_ai = sum(precision_report["by_class"][k]["fn"] for k in ai_classes)
    prec_ai_n = tp_ai + fp_ai
    rec_ai_n = tp_ai + fn_ai
    precision_report["ai_identity_pooled"] = {
        "tp": tp_ai, "fp": fp_ai, "fn": fn_ai,
        "precision": (tp_ai / prec_ai_n) if prec_ai_n else None,
        "precision_wilson": list(wilson_ci(tp_ai, prec_ai_n)) if prec_ai_n else None,
        "recall": (tp_ai / rec_ai_n) if rec_ai_n else None,
        "recall_wilson": list(wilson_ci(tp_ai, rec_ai_n)) if rec_ai_n else None,
    }

    # Disagreement CSV for AnnotatorC adjudication
    disagreements_path = DATA_DIR / "disagreements.csv"
    with disagreements_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["full_name", "class", "llm_a", "llm_b", "llm_c", "extractor_flag", "consensus", "type"])
        for k in keys:
            cons = consensus[k]
            vals = (a[k], b[k], c[k])
            n_distinct = len(set(vals))
            if n_distinct == 1:
                continue
            tag = "terminal" if cons == "TERMINAL_DISAGREE" else "two_of_three"
            w.writerow([k[0], k[1], a[k], b[k], c[k], extractor_flags[k], cons, tag])

    # Write reports
    (DATA_DIR / "kappa_report.json").write_text(json.dumps(kappa_report, indent=2) + "\n")
    (DATA_DIR / "precision_report.json").write_text(json.dumps(precision_report, indent=2) + "\n")

    # Print summary
    print("\n" + "=" * 72)
    print("KAPPA REPORT (3-category: TRUE/FALSE/AMBIGUOUS)")
    print("=" * 72)
    print(f"Fleiss 3-way κ: {fleiss_3way:.4f}")
    print(f"Pairwise Cohen κ: A-B {ka_b:.4f}, A-C {ka_c:.4f}, B-C {kb_c:.4f}")
    print(f"Agreement: unanimous {unanimous}/{n_pairs}, 2-of-3 {two_of_three}, all-disagree {terminal}")
    print(f"\nBinary collapse (AMBIGUOUS→FALSE) Fleiss κ: {fleiss_bin:.4f}")
    print(f"Binary pairwise: A-B {ka_b_bin:.4f}, A-C {ka_c_bin:.4f}, B-C {kb_c_bin:.4f}")

    print("\n" + "=" * 72)
    print("PER-CLASS EXTRACTOR PRECISION (vs 2-of-3 majority consensus, binary)")
    print("=" * 72)
    for klass in CLASSES:
        c = precision_report["by_class"][klass]
        prec_str = f"{c['precision']:.3f} [{c['precision_wilson_lo']:.3f},{c['precision_wilson_hi']:.3f}]" if c['precision'] is not None else "N/A"
        rec_str = f"{c['recall']:.3f} [{c['recall_wilson_lo']:.3f},{c['recall_wilson_hi']:.3f}]" if c['recall'] is not None else "N/A"
        print(f"  {klass:<10}: ext-true n={c['extractor_true_count']:2d}, consensus-true n={c['consensus_true_count']:2d}, term-dis={c['terminal_disagreements']:2d}")
        print(f"             precision={prec_str}, recall={rec_str}")

    print("\nAI-identity pooled (model+dataset+service):")
    ai = precision_report["ai_identity_pooled"]
    if ai["precision"] is not None:
        print(f"  precision={ai['precision']:.3f} [{ai['precision_wilson'][0]:.3f},{ai['precision_wilson'][1]:.3f}] (n={ai['tp']+ai['fp']})")
    if ai["recall"] is not None:
        print(f"  recall={ai['recall']:.3f} [{ai['recall_wilson'][0]:.3f},{ai['recall_wilson'][1]:.3f}] (n={ai['tp']+ai['fn']})")

    print(f"\nDisagreements CSV: {disagreements_path}")


if __name__ == "__main__":
    main()
