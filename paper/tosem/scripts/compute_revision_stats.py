"""Compute verifiable supplementary statistics and audit facts for the TOSEM revision.

Usage (from repo root or anywhere; standard library only, read-only over study data):
    python3 ai_supply_chain/paper/tosem/scripts/compute_revision_stats.py

Reads ONLY real local study artifacts under:
  - data/v2/seart_frame/
  - data/v2/exp005_study/
  - data/v2/exp005_study_analysis/
  - data/v2/exp005_local/study-1/
  - experiments/EXP-2026-002/
  - experiments/EXP-2026-004/
  - experiments/EXP-2026-005/

Writes ONLY:
  - architecture-review/tosem_revision_facts.json
  - architecture-review/tosem_revision_facts.md

No network calls, no model calls, no randomness, no mutations to locked study artifacts.
"""

from __future__ import annotations

import csv
import gzip
import json
import math
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
A = ROOT / "data/v2/exp005_study_analysis"
STUDY = ROOT / "data/v2/exp005_study"
SEART = ROOT / "data/v2/seart_frame"
STUDY1 = ROOT / "data/v2/exp005_local/study-1"
EXP002 = ROOT / "experiments/EXP-2026-002"
EXP004 = ROOT / "experiments/EXP-2026-004"
EXP005 = ROOT / "experiments/EXP-2026-005"

OUT_JSON = ROOT / "architecture-review/tosem_revision_facts.json"
OUT_MD = ROOT / "architecture-review/tosem_revision_facts.md"

# ---------------------------------------------------------------------------
# Tool definitions (matching paper/tosem/scripts/make_case_analysis.py)
# ---------------------------------------------------------------------------
AIBOM_RECIPES = [
    ("aibomgen-cli_default.json", "aibomgen-cli, default"),
    ("airom_pinned-rules.json", "airom, pinned rules"),
    ("cdxgen_aibom.json", "cdxgen, AIBOM mode"),
    ("cdxgen_t-ai.json", "cdxgen, T-AI mode"),
    ("deltacodec-aibom-cli_default.json", "deltacodec-aibom-cli, default"),
    ("hts-aibom_default.json", "hts-aibom, default"),
    ("operational-aibom_default.json", "operational-aibom, default"),
    ("trusera-ai-bom_default.json", "trusera-ai-bom, default"),
    ("trusera-ai-bom_deep.json", "trusera-ai-bom, --deep"),
]
CONTROL_RECIPES = [
    ("aisbom_default.json", "aisbom (control)"),
    ("cdxgen_default.json", "cdxgen, default SBOM (control)"),
    ("pip-audit_default.json", "pip-audit (control)"),
    ("syft_default.json", "syft (control)"),
    ("trivy_default.json", "trivy (control)"),
]
SUPPLEMENTARY_RECIPE = ("akumar-aibom_source-run.json", "akumar-aibom, source run (supplementary)")

# ---------------------------------------------------------------------------
# Explicit, auditable SE project archetype mapping for all 89 analysis repos
# Grounded in each repository's README, topics, and directory layout from
# data/v2/exp005_local/study-1/aibomgen-cli_default/<repo>/src and SEART metadata.
# ---------------------------------------------------------------------------
ARCHETYPE_LABELS = {
    "research_paper_code": "Research / Training / Paper Code",
    "library_framework": "Library / SDK / Framework / Runtime",
    "app_ui_plugin": "End-User App / UI / Plugin / Service",
    "benchmark_dataset_tutorial": "Benchmark / Dataset / Tutorial / Collection",
}

REPO_ARCHETYPE: dict[str, str] = {
    # Research / Training / Paper Code (44)
    "alinlab__s-clip": "research_paper_code",
    "AMAP-ML__Tree-GRPO": "research_paper_code",
    "cnyvfang__CORUN-Colabator": "research_paper_code",
    "ctrl-z-9000-times__htm_experiments": "research_paper_code",
    "CzzzzH__FreeArt3D": "research_paper_code",
    "dccuchile__lightweight-spanish-language-models": "research_paper_code",
    "declare-lab__HyperTTS": "research_paper_code",
    "etetteh__sota-data-augmentation-and-optimizers": "research_paper_code",
    "evelynfan__faceformer": "research_paper_code",
    "facebookresearch__cmr": "research_paper_code",
    "fenhua__detdak": "research_paper_code",
    "flowersteam__LLM-Culture": "research_paper_code",
    "HelloWorldLTY__BAITSAO": "research_paper_code",
    "hscspring__multi-label-text-classification-for-chinese": "research_paper_code",
    "jmhb0__view_neti": "research_paper_code",
    "kibok90__iccv2019-inc": "research_paper_code",
    "kimgeonung__bigcolor": "research_paper_code",
    "LiewFeng__TeaCache": "research_paper_code",
    "LOG-postech__Sassha": "research_paper_code",
    "machengcheng2016__Subspace-Prompt-Learning": "research_paper_code",
    "MaverickRen__PixelLM": "research_paper_code",
    "NEUIR__Uncode": "research_paper_code",
    "pengfei-luo__ImageScope": "research_paper_code",
    "pyvandenbussche__transformers-ner": "research_paper_code",
    "Rapisurazurite__CamoDiffusion": "research_paper_code",
    "ShineChen1024__oms-Diffusion": "research_paper_code",
    "shunzh__code-ai-tree-search": "research_paper_code",
    "sjm1992st__simple-cnn": "research_paper_code",
    "slp-rl__sc-phase": "research_paper_code",
    "SonyResearch__Woosh": "research_paper_code",
    "tencent-ailab__trinet": "research_paper_code",
    "tencentarc__masactrl": "research_paper_code",
    "thedavehogue__glassdoor-analysis": "research_paper_code",
    "THUDM__GLM-Edge": "research_paper_code",
    "uclaml__SPPO": "research_paper_code",
    "viczong__extract_covid19_events_from_twitter": "research_paper_code",
    "VLR-CVC__vlm-training": "research_paper_code",
    "wang-research-lab__agentinstruct": "research_paper_code",
    "yukkai__UrFound": "research_paper_code",
    "yws-wxs__Vim-F": "research_paper_code",
    "zhengyushan__kat": "research_paper_code",
    "zhizdev__mvdfusion": "research_paper_code",
    "zhoujx4__nlp-series-sentence-embeddings": "research_paper_code",
    "ZJU-REAL__TTPO": "research_paper_code",
    # Library / SDK / Framework / Runtime (21)
    "AI4WA__Docs2KG": "library_framework",
    "apenab__pyrlm-runtime": "library_framework",
    "argonne-lcf__ChemGraph": "library_framework",
    "ChandanKSahu__MiRAGE": "library_framework",
    "DeepWok__mase": "library_framework",
    "diva-dia__deepdiva": "library_framework",
    "DragonHPC__dragon": "library_framework",
    "dref360__spectral-metric": "library_framework",
    "emanuega__merlin": "library_framework",
    "facebookresearch__minihack": "library_framework",
    "h9-tec__KV-planner": "library_framework",
    "mage-ai__mage-ai": "library_framework",
    "moona3k__mlx-qwen3-asr": "library_framework",
    "nabeelxy__syara": "library_framework",
    "reactive-systems__ml2": "library_framework",
    "Sandrro__sloyka": "library_framework",
    "tianyic__only_train_once": "library_framework",
    "Tractables__pyjuice": "library_framework",
    "up9inc__mockintosh": "library_framework",
    "Xmaster6y__tdhook": "library_framework",
    "ZHZisZZ__dllm-trainer": "library_framework",
    # End-User App / UI / Plugin / Service (10)
    "Anikethh__IRIS-Interactive-Research-Ideation-System": "app_ui_plugin",
    "boatbomber__Roblox-Docs-AI-Search": "app_ui_plugin",
    "borhen68__TokenTamer": "app_ui_plugin",
    "explosion__spacy-services": "app_ui_plugin",
    "jax-explorer__ComfyUI-DreamO": "app_ui_plugin",
    "jeankassio__ComfyUI-AceStep_SFT": "app_ui_plugin",
    "kabushPasha__HTools": "app_ui_plugin",
    "PkmX__orpheus-chat-webui": "app_ui_plugin",
    "renswickd__rag-master-repo": "app_ui_plugin",
    "rootLocalGhost__ArtTic-LAB": "app_ui_plugin",
    # Benchmark / Dataset / Tutorial / Collection (14)
    "AKSW__LLM-KG-Bench": "benchmark_dataset_tutorial",
    "benchopt__benchmark_tsfm": "benchmark_dataset_tutorial",
    "charlie-chann__ai-agent-langgraph-main": "benchmark_dataset_tutorial",
    "ChartGalaxy__ChartGalaxy": "benchmark_dataset_tutorial",
    "ContextualAI__bird-sql": "benchmark_dataset_tutorial",
    "dhyaneesh__awesome-jax-flax-llms": "benchmark_dataset_tutorial",
    "fitzpchao__RSEvalKit": "benchmark_dataset_tutorial",
    "GPBench__TinyverseGP": "benchmark_dataset_tutorial",
    "huggingface__picotron_tutorial": "benchmark_dataset_tutorial",
    "picovoice__speech-to-text-benchmark": "benchmark_dataset_tutorial",
    "r0b0tlab__r0b0bench": "benchmark_dataset_tutorial",
    "scu-zjz__IMDLBenCo": "benchmark_dataset_tutorial",
    "xfhelen__MMBench": "benchmark_dataset_tutorial",
    "ydli-ai__RedNote-Vibe": "benchmark_dataset_tutorial",
}


# ---------------------------------------------------------------------------
# Pure-Python statistics helpers (quantile, Mann-Whitney U, Cliff's delta)
# ---------------------------------------------------------------------------
def percentile_linear(vals: list[float], p: float) -> float:
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return float("nan")
    if n == 1:
        return float(s[0])
    idx = (n - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(s[lo])
    return float(s[lo] + (idx - lo) * (s[hi] - s[lo]))


def summary_stats(vals: list[float]) -> dict[str, float | int]:
    q1 = percentile_linear(vals, 0.25)
    med = percentile_linear(vals, 0.50)
    q3 = percentile_linear(vals, 0.75)
    return {
        "n": len(vals),
        "min": min(vals),
        "q1": round(q1, 2),
        "median": round(med, 2),
        "q3": round(q3, 2),
        "iqr": round(q3 - q1, 2),
        "max": max(vals),
        "mean": round(statistics.fmean(vals), 2),
    }


def mann_whitney_u(x: list[float], y: list[float]) -> dict[str, float]:
    """Two-sided Mann-Whitney U test (normal approx with tie & continuity correction) + Cliff's delta."""
    n1, n2 = len(x), len(y)
    combined = [(v, 0) for v in x] + [(v, 1) for v in y]
    combined.sort(key=lambda t: t[0])

    ranks = [0.0] * (n1 + n2)
    tie_sizes: list[int] = []
    i = 0
    while i < len(combined):
        j = i + 1
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        if j - i > 1:
            tie_sizes.append(j - i)
        i = j

    r1 = sum(ranks[k] for k in range(len(combined)) if combined[k][1] == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    u2 = n1 * n2 - u1
    u_stat = min(u1, u2)

    N = n1 + n2
    tie_corr = sum(t**3 - t for t in tie_sizes)
    var_u = (n1 * n2 / 12.0) * ((N + 1.0) - tie_corr / (N * (N - 1.0)))
    mu_u = n1 * n2 / 2.0
    if var_u <= 0:
        z = 0.0
        p_val = 1.0
    else:
        z = (abs(u1 - mu_u) - 0.5) / math.sqrt(var_u)
        z = max(0.0, z)
        p_val = math.erfc(z / math.sqrt(2.0))

    # Cliff's delta: P(y > x) - P(y < x) so positive means group y (missing) > group x (analysed)
    gt = sum(1 for a in x for b in y if b > a)
    lt = sum(1 for a in x for b in y if b < a)
    cliffs_delta = (gt - lt) / (n1 * n2)

    return {
        "u_group1": round(u1, 2),
        "u_group2": round(u2, 2),
        "u_min": round(u_stat, 2),
        "z": round(z, 4),
        "p_value_two_sided": round(p_val, 6),
        "cliffs_delta_missing_minus_analysed": round(cliffs_delta, 4),
    }


def whole_token(tok: str, text: str) -> bool:
    i = text.find(tok)
    while i >= 0:
        before = text[i - 1] if i > 0 else " "
        after = text[i + len(tok)] if i + len(tok) < len(text) else " "
        if not (before.isalnum() or before in "_-/.") and not (after.isalnum() or after in "_-/"):
            return True
        i = text.find(tok, i + 1)
    return False


def count_checkout_py_loc(repo_id: str) -> dict[str, int]:
    """Count non-empty Python lines and Python file count directly in frozen checkout."""
    src_dir = STUDY1 / "aibomgen-cli_default" / repo_id / "src"
    if not src_dir.exists():
        src_dir = STUDY1 / "aibomgen-cli_default" / repo_id / "target"
    py_files = 0
    py_nonempty_lines = 0
    py_total_lines = 0
    for p in src_dir.rglob("*.py"):
        if ".git" in p.parts or not p.is_file():
            continue
        py_files += 1
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        py_total_lines += len(lines)
        py_nonempty_lines += sum(1 for ln in lines if ln.strip())
    return {
        "checkout_py_files": py_files,
        "checkout_py_nonempty_loc": py_nonempty_lines,
        "checkout_py_total_lines": py_total_lines,
    }


# ---------------------------------------------------------------------------
# Item 1: Subject characteristics (89 vs 8 attrition + archetypes)
# ---------------------------------------------------------------------------
def compute_item1_subjects_and_attrition(
    repos89: list[str],
    sites: list[dict[str, Any]],
) -> dict[str, Any]:
    sel_data = json.loads((STUDY / "selected/study.repositories.json").read_text())["repositories"]
    excls = json.loads((A / "inputs/exclusions.json").read_text())
    ref_lock = json.loads((A / "reference.lock.json").read_text())
    inp_repos = json.loads((A / "inputs/repositories.json").read_text())["repositories"]
    stratum_by_repo = {r["label"]: r["validation_stratum"] for r in inp_repos}

    excl_reason = {e["repo"]: e["reason"] for e in ref_lock["excluded"]}
    assert set(excl_reason) == set(excls)
    assert set(repos89) == set(REPO_ARCHETYPE), "Archetype map must cover all 89 repos exactly"
    assert len(sel_data) == 97

    seart_ids = {str(r["seart_id"]) for r in sel_data}
    seart_rows: dict[str, dict[str, str]] = {}
    with gzip.open(SEART / "seart_python_stars10.raw", "rt", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            if row["id"] in seart_ids:
                seart_rows[row["id"]] = row
    assert len(seart_rows) == 97

    # Per-repo site metrics for the 89 analysed repos
    sites_by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in sites:
        sites_by_repo[s["repo"]].append(s)

    records97: list[dict[str, Any]] = []
    for r in sel_data:
        rid = r["id"]
        sr = seart_rows[str(r["seart_id"])]
        py_cloc = 0
        if sr.get("metrics"):
            for m in json.loads(sr["metrics"]):
                if m.get("language") == "Python":
                    py_cloc = int(m.get("codeLines", 0))
        mf = json.loads(Path(r["screen_source_manifest"]).read_text())
        tracked_files = len(mf["files"])
        tracked_py_files = sum(1 for fp in mf["files"] if fp.endswith(".py"))
        tracked_ipynb_files = sum(1 for fp in mf["files"] if fp.endswith(".ipynb"))
        tracked_bytes = int(mf["tracked_regular_bytes"])
        ck_py = count_checkout_py_loc(rid)

        group = "analysed_89" if rid in repos89 else "missing_8"
        loss_kind = None
        if group == "missing_8":
            rsn = excl_reason[rid]
            if "annotation-stage" in rsn:
                loss_kind = "annotation_failure"
            elif "case-colliding" in rsn:
                loss_kind = "apfs_materialisation_failure"
            else:
                loss_kind = "checkout_failure"

        rec = {
            "repo": rid,
            "canonical_repo": r["canonical_repo"],
            "seart_id": str(r["seart_id"]),
            "group": group,
            "loss_kind": loss_kind,
            "loss_reason": excl_reason.get(rid),
            "sha": r["sha"],
            "star_band": r["star_band"],
            "stars": int(sr["stargazers"]),
            "size_kb": int(sr["size"]),
            "commits": int(sr["commits"]),
            "contributors": int(sr["contributors"]) if sr["contributors"] else 0,
            "forks": int(sr["forks"]) if sr["forks"] else 0,
            "seart_code_lines": int(sr["codeLines"]) if sr["codeLines"] else 0,
            "seart_py_code_lines": py_cloc,
            "tracked_files": tracked_files,
            "tracked_py_files": tracked_py_files,
            "tracked_ipynb_files": tracked_ipynb_files,
            "tracked_bytes": tracked_bytes,
            "checkout_py_files": ck_py["checkout_py_files"],
            "checkout_py_nonempty_loc": ck_py["checkout_py_nonempty_loc"],
            "created_year": (sr.get("createdAt") or "")[:4],
            "last_commit_year": (sr.get("lastCommit") or "")[:4],
            "license": sr.get("license") or "(none)",
            "is_archived": sr.get("isArchived") == "true",
            "validation_stratum": stratum_by_repo.get(rid),
            "archetype": REPO_ARCHETYPE.get(rid),
        }
        records97.append(rec)

    rec89 = [x for x in records97 if x["group"] == "analysed_89"]
    rec8 = [x for x in records97 if x["group"] == "missing_8"]
    rec6_annot = [x for x in rec8 if x["loss_kind"] == "annotation_failure"]
    assert len(rec89) == 89 and len(rec8) == 8 and len(rec6_annot) == 6

    metrics = [
        "stars",
        "size_kb",
        "commits",
        "contributors",
        "seart_code_lines",
        "seart_py_code_lines",
        "tracked_files",
        "tracked_py_files",
        "tracked_bytes",
        "checkout_py_nonempty_loc",
    ]
    comparison_89_vs_8: dict[str, Any] = {}
    comparison_89_vs_6_annot: dict[str, Any] = {}
    for m in metrics:
        v89 = [float(x[m]) for x in rec89]
        v8 = [float(x[m]) for x in rec8]
        v6 = [float(x[m]) for x in rec6_annot]
        comparison_89_vs_8[m] = {
            "analysed_89": summary_stats(v89),
            "missing_8": summary_stats(v8),
            "mann_whitney_u": mann_whitney_u(v89, v8),
        }
        comparison_89_vs_6_annot[m] = {
            "analysed_89": summary_stats(v89),
            "missing_6_annotation": summary_stats(v6),
            "mann_whitney_u": mann_whitney_u(v89, v6),
        }

    # Categorical summaries for the 89 analysed repos
    star_bands_89 = dict(Counter(x["star_band"] for x in rec89))
    last_commit_years_89 = dict(sorted(Counter(x["last_commit_year"] for x in rec89).items()))
    created_years_89 = dict(sorted(Counter(x["created_year"] for x in rec89).items()))
    licenses_89 = dict(Counter(x["license"] for x in rec89).most_common(12))
    archived_89 = sum(1 for x in rec89 if x["is_archived"])
    family_89 = dict(Counter((x["validation_stratum"] or "").split("|")[0] for x in rec89))

    # Stratify RQ1 by SE project archetype
    archetype_summary: dict[str, Any] = {}
    for arch_key, arch_label in ARCHETYPE_LABELS.items():
        arch_repos = sorted(r for r, a in REPO_ARCHETYPE.items() if a == arch_key)
        elig_repos = 0
        det_repos = 0
        n_elig_sites = 0
        n_det_sites = 0
        n_und_sites = 0
        n_ext_sites = 0
        n_alias_sites = 0
        n_codebook_sites = 0
        n_other_sites = 0
        repo_und_shares: list[float] = []
        repo_ext_shares: list[float] = []

        for rid in arch_repos:
            rs = [s for s in sites_by_repo[rid] if s["eligible"]]
            if rs:
                elig_repos += 1
            det = [s for s in rs if s["determined"]]
            if det:
                det_repos += 1
            und = [s for s in rs if not s["determined"]]
            ext = [s for s in und if (s.get("reason") or "").lower().startswith("missing external value/config")]
            ali = [s for s in und if (s.get("reason") or "").lower().startswith("ambiguous alias")]
            cb = [s for s in und if (s.get("reason") or "").lower().startswith("codebook ambiguity")]
            oth = len(und) - len(ext) - len(ali) - len(cb)

            n_elig_sites += len(rs)
            n_det_sites += len(det)
            n_und_sites += len(und)
            n_ext_sites += len(ext)
            n_alias_sites += len(ali)
            n_codebook_sites += len(cb)
            n_other_sites += oth
            if rs:
                repo_und_shares.append(len(und) / len(rs))
                repo_ext_shares.append(len(ext) / len(rs))

        archetype_summary[arch_key] = {
            "label": arch_label,
            "n_repos": len(arch_repos),
            "share_of_89_repos": round(len(arch_repos) / 89.0, 4),
            "n_eligible_repos": elig_repos,
            "n_repos_with_determined_site": det_repos,
            "eligible_sites": n_elig_sites,
            "determined_sites": n_det_sites,
            "undetermined_sites": n_und_sites,
            "external_input_sites": n_ext_sites,
            "legacy_alias_sites": n_alias_sites,
            "codebook_ambiguity_sites": n_codebook_sites,
            "other_undetermined_sites": n_other_sites,
            "pooled_undetermined_share": round(n_und_sites / n_elig_sites, 4) if n_elig_sites else None,
            "pooled_external_input_share": round(n_ext_sites / n_elig_sites, 4) if n_elig_sites else None,
            "pooled_legacy_alias_share": round(n_alias_sites / n_elig_sites, 4) if n_elig_sites else None,
            "repo_macro_undetermined_share": round(statistics.fmean(repo_und_shares), 4) if repo_und_shares else None,
            "repo_macro_external_input_share": round(statistics.fmean(repo_ext_shares), 4) if repo_ext_shares else None,
            "repos": arch_repos,
        }

    return {
        "sources": [
            "data/v2/exp005_study/selected/study.repositories.json",
            "data/v2/seart_frame/seart_python_stars10.raw",
            "data/v2/exp005_study_analysis/repos89.txt",
            "data/v2/exp005_study_analysis/inputs/exclusions.json",
            "data/v2/exp005_study_analysis/reference.lock.json",
            "data/v2/exp005_study_analysis/reference/sites.json",
            "data/v2/exp005_local/study-1/aibomgen-cli_default/<repo>/src",
        ],
        "counts": {
            "screen_positive_total": 97,
            "analysed": 89,
            "missing_total": 8,
            "missing_by_kind": dict(Counter(x["loss_kind"] for x in rec8)),
        },
        "analysed_89_categorical": {
            "star_bands": star_bands_89,
            "last_commit_years": last_commit_years_89,
            "created_years": created_years_89,
            "top_licenses": licenses_89,
            "archived_count": archived_89,
            "primary_library_strata": family_89,
        },
        "attrition_89_vs_8": comparison_89_vs_8,
        "attrition_89_vs_6_annotation_failures": comparison_89_vs_6_annot,
        "missing_8_detail": [
            {
                "repo": x["repo"],
                "loss_kind": x["loss_kind"],
                "loss_reason": x["loss_reason"],
                "stars": x["stars"],
                "size_kb": x["size_kb"],
                "commits": x["commits"],
                "seart_code_lines": x["seart_code_lines"],
                "seart_py_code_lines": x["seart_py_code_lines"],
                "tracked_files": x["tracked_files"],
                "tracked_py_files": x["tracked_py_files"],
                "tracked_bytes": x["tracked_bytes"],
                "checkout_py_nonempty_loc": x["checkout_py_nonempty_loc"],
            }
            for x in sorted(rec8, key=lambda d: d["seart_py_code_lines"], reverse=True)
        ],
        "archetypes_89": archetype_summary,
    }


# ---------------------------------------------------------------------------
# Item 2: Missing provenance details
# ---------------------------------------------------------------------------
def compute_item2_provenance() -> dict[str, Any]:
    fetch_receipt = json.loads((SEART / "fetch_receipt.json").read_text())
    frame_summary = json.loads((SEART / "frame_summary.json").read_text())
    headers_txt = (SEART / "headers.txt").read_text()
    date_match = re.search(r"^Date:\s*(.+)$", headers_txt, re.M)
    disp_match = re.search(r"^Content-Disposition:\s*(.+)$", headers_txt, re.M)

    drand = json.loads((STUDY / "drand.json").read_text())
    adapters_meta = json.loads((A / "inputs/adapters.json").read_text())
    adapter_val_md = (EXP005 / "generators/local/ADAPTER_VALIDATION.md").read_text()
    m0_md = (EXP005 / "prep/generator_m0_decisions.md").read_text()

    # Exact failure records for the 2 failed AIBOM runs + cdxgen_default OOM
    t07_rec = json.loads((STUDY1 / "cdxgen_t-ai/ShineChen1024__oms-Diffusion/record.json").read_text())
    t08_rec = json.loads(
        (STUDY1 / "deltacodec-aibom-cli_default/hscspring__multi-label-text-classification-for-chinese/record.json").read_text()
    )
    t06_oom = json.loads((STUDY1 / "cdxgen_default/mage-ai__mage-ai/record.json").read_text())

    # Verify across all 89 analysed repos in release/runs.json and study-1/cells.jsonl
    runs89 = json.loads((A / "release/runs.json").read_text())
    tool_codes = json.loads((EXP005 / "pipeline/tool_codes.json").read_text())
    code_to_recipe = {v: k for k, v in tool_codes.items()}
    failed_runs89 = Counter((r["tool"], code_to_recipe[r["tool"]], r["status"]) for r in runs89 if r["status"] != "complete")

    # Also verify that other recipes succeeded on the same two target repos!
    cells = [json.loads(ln) for ln in (STUDY1 / "cells.jsonl").open()]
    other_ok_oms = sum(
        1 for c in cells if c["label"] == "ShineChen1024__oms-Diffusion" and c["outcome"] == "completed"
    )
    other_ok_hsc = sum(
        1
        for c in cells
        if c["label"] == "hscspring__multi-label-text-classification-for-chinese" and c["outcome"] == "completed"
    )

    return {
        "sources": [
            "data/v2/seart_frame/fetch_receipt.json",
            "data/v2/seart_frame/headers.txt",
            "data/v2/seart_frame/frame_summary.json",
            "data/v2/exp005_study/drand.json",
            "experiments/EXP-2026-005/generators/local/ADAPTER_VALIDATION.md",
            "experiments/EXP-2026-005/prep/generator_m0_decisions.md",
            "data/v2/exp005_study_analysis/inputs/adapters.json",
            "data/v2/exp005_local/study-1/cdxgen_t-ai/ShineChen1024__oms-Diffusion/record.json",
            "data/v2/exp005_local/study-1/deltacodec-aibom-cli_default/hscspring__multi-label-text-classification-for-chinese/record.json",
            "data/v2/exp005_local/study-1/cdxgen_default/mage-ai__mage-ai/record.json",
            "data/v2/exp005_study_analysis/release/runs.json",
        ],
        "seart_ghs": {
            "url": fetch_receipt["url"],
            "download_start_utc": fetch_receipt["start"],
            "download_end_utc": fetch_receipt["end"],
            "http_date_header": date_match.group(1).strip() if date_match else None,
            "content_disposition": disp_match.group(1).strip() if disp_match else None,
            "local_raw_file": "data/v2/seart_frame/seart_python_stars10.raw",
            "bytes": fetch_receipt["bytes"],
            "sha256": fetch_receipt["sha256"],
            "records_total": frame_summary["records"],
            "forks_excluded": frame_summary["forks"],
            "non_fork_records": frame_summary["non_fork"],
            "archived_in_export": frame_summary["archived"],
            "development_v_exclusions": 13,
            "final_frame_size": frame_summary["non_fork"] - 13,
        },
        "drand": {
            "chain_hash": drand["chain_hash"],
            "round": drand["round"],
            "url": drand["url"],
            "registration_timestamp_utc": drand["registration_timestamp"],
            "scheduled_time_utc": drand["scheduled_time"],
            "fetch_time_utc": drand["fetch_time"],
            "randomness_hex": drand["randomness"],
            "derived_seed_hex": drand["seed"],
            "seed_encoding": drand["seed_encoding"],
        },
        "adapter_validation_models": {
            "independent_reimplementation_model": "Codex (gpt-6.1-sol, reasoning effort high)",
            "independent_reimplementation_evidence": "experiments/EXP-2026-005/generators/local/ADAPTER_VALIDATION.md:9 and prep/generator_m0_decisions.md:7",
            "sample_20pct_hand_check_model": "Claude Opus 5.5 (main session; Co-Authored-By on freeze commit b5d49a141d5b7f1957920c291eb6ce1560331dd8)",
            "frozen_commit": adapters_meta["frozen_commit"],
            "development_cells_checked": "150/150 identical G (278 triples before airom concludedValue fix; 280 triples after fix)",
            "sample_cells_checked": "30/150 (20%, SHA-256 seeded draw)",
            "verified_in_docs": ("gpt-6.1-sol" in adapter_val_md) and ("gpt-6.1-sol" in m0_md),
        },
        "failed_generator_runs_in_89": {
            "summary_by_tool": {f"{t} ({rec})": cnt for (t, rec, _), cnt in sorted(failed_runs89.items())},
            "aibom_failed_runs": [
                {
                    "tool_code": "T07",
                    "configuration": "cdxgen, T-AI mode (cdxgen_t-ai.json)",
                    "repo": t07_rec["label"],
                    "repo_url": t07_rec["repo"],
                    "sha": t07_rec["sha"],
                    "outcome": t07_rec["outcome"],
                    "failed_phase": t07_rec["phases"][0]["phase"],
                    "exit_code": t07_rec["phases"][0]["exit"],
                    "wall_s": t07_rec["phases"][0]["wall_s"],
                    "oom_kill": t07_rec["phases"][0]["oom_kill"],
                    "remote_refused_exact_sha": t07_rec["phases"][0]["last_json"]["remote_refused_exact_sha"],
                    "exact_error": t07_rec["phases"][0]["last_json"]["error"],
                    "other_recipes_completed_on_same_repo": other_ok_oms,
                    "diagnosis": "Transient GitHub shallow git-fetch pack corruption (failed to read delta-pack base object / unpack-objects failed) before generator invocation; 13 other recipes (all except pip-audit) fetched and completed on the exact same commit.",
                },
                {
                    "tool_code": "T08",
                    "configuration": "deltacodec-aibom-cli, default (deltacodec-aibom-cli_default.json)",
                    "repo": t08_rec["label"],
                    "repo_url": t08_rec["repo"],
                    "sha": t08_rec["sha"],
                    "outcome": t08_rec["outcome"],
                    "failed_phase": t08_rec["phases"][0]["phase"],
                    "exit_code": t08_rec["phases"][0]["exit"],
                    "wall_s": t08_rec["phases"][0]["wall_s"],
                    "oom_kill": t08_rec["phases"][0]["oom_kill"],
                    "remote_refused_exact_sha": t08_rec["phases"][0]["last_json"]["remote_refused_exact_sha"],
                    "exact_error": t08_rec["phases"][0]["last_json"]["error"],
                    "other_recipes_completed_on_same_repo": other_ok_hsc,
                    "diagnosis": "Transient GitHub shallow git-fetch transport error (bad tree object / remote did not send all necessary objects) before generator invocation; 13 other recipes (all except pip-audit) fetched and completed on the exact same commit.",
                },
            ],
            "control_failures": {
                "T06_cdxgen_default_oom": {
                    "repo": t06_oom["label"],
                    "outcome": t06_oom["outcome"],
                    "memory_limit_mb": t06_oom["limits"]["memory_mb"],
                    "run_phase": [p for p in t06_oom["phases"] if p["phase"] == "run"][0],
                },
                "T11_pip_audit_default": "89/89 tool_failed (offline container with --network none; pip-audit requires network PyPI/OSV access).",
            },
        },
    }


# ---------------------------------------------------------------------------
# Item 3: Dual-definition sensitivity for RQ1 & RQ2
# ---------------------------------------------------------------------------
def compute_macro_recall(
    ref_rels_by_repo: dict[str, set[str]],
    emitted_by_tool_repo: dict[tuple[str, str], set[str]],
    tool: str,
    completed_repos: set[str] | None = None,
) -> dict[str, Any]:
    """Compute exact S1 repository-macro recall (equal repo weights, conditional on non-empty ref inventory)."""
    repos_nonempty = sorted(r for r, rels in ref_rels_by_repo.items() if rels)
    if completed_repos is not None:
        repos_nonempty = [r for r in repos_nonempty if r in completed_repos]
    n_repos = len(repos_nonempty)
    num = 0.0
    total_rels = 0
    found_rels = 0
    for r in repos_nonempty:
        ref_set = ref_rels_by_repo[r]
        got_set = emitted_by_tool_repo.get((tool, r), set())
        hits = len(ref_set & got_set)
        num += hits / len(ref_set)
        total_rels += len(ref_set)
        found_rels += hits
    macro = num / n_repos if n_repos else 0.0
    micro = found_rels / total_rels if total_rels else 0.0
    return {
        "macro_recall": macro,
        "macro_numerator": num,
        "n_repos": n_repos,
        "micro_recall": micro,
        "found_relations": found_rels,
        "total_relations": total_rels,
    }


def compute_item3_sensitivity(
    sites: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    tool_codes: dict[str, str],
) -> dict[str, Any]:
    prov = json.loads((A / "reference/site_provenance.json").read_text())
    pmap = {(p["repo"], p["site"]): p for p in prov}

    elig = [s for s in sites if s["eligible"]]
    det = [s for s in elig if s["determined"]]
    und = [s for s in elig if not s["determined"]]
    assert len(elig) == 883 and len(det) == 173 and len(und) == 710

    def rcat(s: dict[str, Any]) -> str:
        rl = (s.get("reason") or "").strip().lower()
        if rl.startswith("missing external value/config"):
            return "external_input"
        if rl.startswith("ambiguous alias"):
            return "legacy_alias"
        if rl.startswith("codebook ambiguity"):
            return "codebook_ambiguity"
        return "other"

    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in und:
        by_cat[rcat(s)].append(s)
    assert len(by_cat["external_input"]) == 527
    assert len(by_cat["legacy_alias"]) == 155
    assert len(by_cat["codebook_ambiguity"]) == 17
    assert len(by_cat["other"]) == 11

    # Legacy alias breakdown: pure literal/constant vs config/cli-bounded alias sets
    la_sites = by_cat["legacy_alias"]
    la_pure_lit_const = [s for s in la_sites if {r[0] for r in s["routes"]}.issubset({"literal", "constant"})]
    la_non_lit_const = [s for s in la_sites if not {r[0] for r in s["routes"]}.issubset({"literal", "constant"})]
    la_by_channel = Counter(tuple(sorted({r[0] for r in s["routes"]})) for s in la_sites)
    la_by_type = Counter(s["type"] for s in la_sites)

    # External input breakdown: how many have a literal/constant static default route in source
    ext_sites = by_cat["external_input"]
    ext_with_lit_const_route = [s for s in ext_sites if any(r[0] in ("literal", "constant") for r in s["routes"])]
    ext_with_orig_identities = [
        s
        for s in ext_sites
        if (pmap[(s["repo"], s["site"])].get("original_A") or {}).get("identities")
        or (pmap[(s["repo"], s["site"])].get("original_B") or {}).get("identities")
    ]
    # Check primary external channel presence across the 527 sites
    ext_has_channel = {
        ch: sum(1 for s in ext_sites if any(r[0] == ch for r in s["routes"]))
        for ch in ("cli", "config", "external", "environment", "literal", "constant")
    }

    rq1 = {
        "eligible_total": 883,
        "breakdown": {
            "determined": {"count": 173, "share": round(173 / 883, 4)},
            "legacy_alias": {"count": 155, "share": round(155 / 883, 4)},
            "external_input": {"count": 527, "share": round(527 / 883, 4)},
            "codebook_ambiguity": {"count": 17, "share": round(17 / 883, 4)},
            "other": {"count": 11, "share": round(11 / 883, 4)},
        },
        "legacy_alias_detail": {
            "total": 155,
            "by_type": dict(la_by_type),
            "pure_literal_or_constant": len(la_pure_lit_const),
            "pure_literal_or_constant_share": round(len(la_pure_lit_const) / 155, 4),
            "routed_via_config_or_cli_bounded_set": len(la_non_lit_const),
            "by_route_channels": {"+".join(k): v for k, v in la_by_channel.most_common()},
            "non_literal_sites_note": (
                "All 6 non-literal/constant legacy-alias sites still resolve to finite source-fixed alias sets "
                "(4 in SonyResearch/Woosh restricted by MODELS lookup to {roberta-base, roberta-large}, "
                "1 in LOG-postech/Sassha restricted to {gpt2, gpt2-medium, gpt2-large, gpt2-xl}, "
                "1 in dhyaneesh/awesome-jax-flax-llms config supplying 'wikitext')."
            ),
        },
        "external_input_detail": {
            "total": 527,
            "by_type": dict(Counter(s["type"] for s in ext_sites)),
            "with_literal_or_constant_route_static_default": len(ext_with_lit_const_route),
            "with_literal_or_constant_route_share_of_527": round(len(ext_with_lit_const_route) / 527, 4),
            "with_any_annotator_recorded_identity_in_original_A_or_B": len(ext_with_orig_identities),
            "channel_presence_counts": ext_has_channel,
        },
        "dual_definition_undetermined_shares": {
            "strict_canonical_primary": {
                "determined": 173,
                "undetermined": 710,
                "undetermined_share": round(710 / 883, 4),
            },
            "relaxed_all_155_legacy_aliases_as_determined": {
                "determined": 173 + 155,
                "undetermined": 710 - 155,
                "undetermined_share": round((710 - 155) / 883, 4),
                "delta_pp": round(((710 - 155) / 883 - 710 / 883) * 100, 2),
            },
            "relaxed_149_pure_literal_constant_legacy_aliases_as_determined": {
                "determined": 173 + len(la_pure_lit_const),
                "undetermined": 710 - len(la_pure_lit_const),
                "undetermined_share": round((710 - len(la_pure_lit_const)) / 883, 4),
                "delta_pp": round(((710 - len(la_pure_lit_const)) / 883 - 710 / 883) * 100, 2),
            },
            "hypothetical_legacy_aliases_plus_72_static_default_routes_as_determined": {
                "determined": 173 + 155 + len(ext_with_lit_const_route),
                "undetermined": 710 - 155 - len(ext_with_lit_const_route),
                "undetermined_share": round((710 - 155 - len(ext_with_lit_const_route)) / 883, 4),
            },
        },
    }

    # --- RQ2 sensitivity to human-check errors ---
    hc_sens = json.loads((EXP005 / "human_check/results/sensitivity.json").read_text())
    hc_sample = json.loads((EXP005 / "human_check/sample.json").read_text())
    hc_err = json.loads((EXP005 / "human_check/results/reference_error_rate.json").read_text())

    # Build baseline reference relations by (type, repo)
    ref_model: dict[str, set[str]] = defaultdict(set)
    ref_dataset: dict[str, set[str]] = defaultdict(set)
    for s in det:
        for it in s["identities"]:
            if s["type"] == "model":
                ref_model[s["repo"]].add(it["id"])
            elif s["type"] == "dataset":
                ref_dataset[s["repo"]].add(it["id"])

    # Build emitted canonical relations per (tool, repo) by type
    emitted_model: dict[tuple[str, str], set[str]] = defaultdict(set)
    emitted_dataset: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in outputs:
        if r["canonical"] and isinstance(r["identity"], str) and r["identity"]:
            if r["type"] == "model":
                emitted_model[(r["tool"], r["repo"])].add(r["identity"])
            elif r["type"] == "dataset":
                emitted_dataset[(r["tool"], r["repo"])].add(r["identity"])

    # Verify exact reproduction of published analysis/inventory_T*.json S1 recall!
    aibom_codes = [tool_codes[rec] for rec, _ in AIBOM_RECIPES]
    all_codes = sorted(tool_codes.values())
    code_label = {tool_codes[r]: lab for r, lab in AIBOM_RECIPES + CONTROL_RECIPES + [SUPPLEMENTARY_RECIPE]}

    baseline_model: dict[str, dict[str, Any]] = {}
    baseline_dataset: dict[str, dict[str, Any]] = {}
    for t in all_codes:
        inv = json.loads((A / f"analysis/inventory_{t}.json").read_text())["result"]
        m_calc = compute_macro_recall(ref_model, emitted_model, t)
        d_calc = compute_macro_recall(ref_dataset, emitted_dataset, t)
        assert abs(m_calc["macro_recall"] - inv["model"]["c2"]["s1"]["estimate"]) < 1e-12, (t, m_calc, inv["model"]["c2"]["s1"])
        assert abs(d_calc["macro_recall"] - inv["dataset"]["c2"]["s1"]["estimate"]) < 1e-12, (t, d_calc, inv["dataset"]["c2"]["s1"])
        baseline_model[t] = m_calc
        baseline_dataset[t] = d_calc

    # Sample-verified human-check corrections (from human_check/results/review_sheet_filled.csv):
    # 5 DISPUTED + 1 UND moved to determined (all 6 are model sites, 0 dataset):
    #   - Xmaster6y__tdhook (UND): google/gemma-2-2b (already in ref), mwhanna/gemma-scope-transcoders (new)
    #   - LiewFeng__TeaCache (DISPUTED x4): hpcai-tech/OpenSora-VAE-v1.2, THUDM/CogVideoX-2b, maxin-cn/Latte-1 (x2)
    #   - CzzzzH__FreeArt3D (DISPUTED x1): JeffreyXiang/TRELLIS-image-large (new repo -> 30 model repos)
    hc_added_models = [
        ("Xmaster6y__tdhook", "mwhanna/gemma-scope-transcoders"),
        ("LiewFeng__TeaCache", "hpcai-tech/OpenSora-VAE-v1.2"),
        ("LiewFeng__TeaCache", "THUDM/CogVideoX-2b"),
        ("LiewFeng__TeaCache", "maxin-cn/Latte-1"),
        ("CzzzzH__FreeArt3D", "JeffreyXiang/TRELLIS-image-large"),
    ]
    ref_model_sample_corr = {r: set(v) for r, v in ref_model.items()}
    for repo, mid in hc_added_models:
        ref_model_sample_corr.setdefault(repo, set()).add(mid)

    sample_corr_model: dict[str, dict[str, Any]] = {}
    for t in aibom_codes:
        sc = compute_macro_recall(ref_model_sample_corr, emitted_model, t)
        base_m = baseline_model[t]
        sample_corr_model[t] = {
            "label": code_label[t],
            "baseline_macro": round(base_m["macro_recall"], 4),
            "sample_corrected_macro": round(sc["macro_recall"], 4),
            "delta_macro": round(sc["macro_recall"] - base_m["macro_recall"], 4),
            "baseline_micro": round(base_m["micro_recall"], 4),
            "sample_corrected_micro": round(sc["micro_recall"], 4),
            "baseline_found_over_total": f"{base_m['found_relations']}/{base_m['total_relations']}",
            "sample_corrected_found_over_total": f"{sc['found_relations']}/{sc['total_relations']}",
        }

    base_rank_model = sorted(aibom_codes, key=lambda t: (-baseline_model[t]["macro_recall"], t))
    sc_rank_model = sorted(aibom_codes, key=lambda t: (-sample_corr_model[t]["sample_corrected_macro"], t))

    # Population-extrapolated sensitivity:
    # From sensitivity.json: +36.893 determined sites (173 -> 209.9):
    #   DISPUTED: pop=75, sample=20, 5 moved to det -> +18.75 sites
    #   UND: pop=635, sample=35, 1 moved to det -> +18.143 sites
    # Check type composition of DISPUTED and UND populations in sites.json / human_check sample
    # Use sample.json population breakdown + exact site-to-relation ratio
    pop = hc_sample["population"]
    extra_sites_disputed = pop["DISPUTED"] * (5 / 20)
    extra_sites_und = pop["UND"] * (1 / 35)
    extra_sites_total = extra_sites_disputed + extra_sites_und  # 36.8929

    # Empirical site-to-relation ratios:
    # In locked reference: 173 det sites -> 95 unique relations (63 model from 121 model sites, 32 dataset from 52 dataset sites)
    det_model_sites = sum(1 for s in det if s["type"] == "model")
    det_dataset_sites = sum(1 for s in det if s["type"] == "dataset")
    model_rels_per_site = 63 / det_model_sites  # 63 / 121 = 0.5207
    # In human-check sample: 6 corrected sites -> 5 new unique model relations (0.8333 new rels/site)
    sample_new_rels_per_site = 5 / 6
    # Estimate added unique model relations under both ratios:
    #   (A) Reference ratio: round(36.893 * (63/121)) = 19 extra unique model relations
    #   (B) Sample ratio:    round(36.893 * (5/6))    = 31 extra unique model relations
    #   (C) Conservative upper bound (1 relation per site, 0 dedup): 37 extra unique model relations
    extrap_model_bounds: dict[str, dict[str, Any]] = {}
    # Also compute repo-level macro recall bounds when adding K extra model-bearing repos (worst-case: 0 recall on new repos;
    # best-case: 1.0 recall on new repos). In the sample, 6 corrected sites touched 3 repos, adding 1 NEW model-bearing repo
    # (1/6 = 0.167 new repo per site -> ~6 new model repos for 37 sites, i.e., 29 -> 35 repos; worst-case all 37 in 37 new repos -> 29 -> 66).
    # Even cleaner: exact mathematical worst-case & best-case bounds on BOTH:
    #   (1) Relation-level micro recall with +37 (max) and +20 (ref-ratio) added model relations;
    #   (2) Repo-level macro recall assuming +6 new model repos (sample rate: 1 new repo per 6 sites -> 35 repos)
    #       and +12 new model repos (upper rate: ~1/3 new repos -> 41 repos), plus existing-repo dilution.
    n_base_model_repos = len([r for r, v in ref_model.items() if v])  # 29
    n_base_model_rels = sum(len(v) for v in ref_model.values())  # 63
    n_base_dataset_repos = len([r for r, v in ref_dataset.items() if v])  # 14
    n_base_dataset_rels = sum(len(v) for v in ref_dataset.values())  # 32

    for t in aibom_codes:
        bm = baseline_model[t]
        num = bm["macro_numerator"]
        found = bm["found_relations"]
        extrap_model_bounds[t] = {
            "label": code_label[t],
            "baseline_macro_29repos": round(bm["macro_recall"], 4),
            "baseline_micro_63rels": round(bm["micro_recall"], 4),
            # Micro recall bounds if all ~37 extra determined sites are distinct model relations (+37 -> 100 rels)
            "micro_plus37_all_missed": round(found / (n_base_model_rels + 37), 4),
            "micro_plus37_all_found": round((found + 37) / (n_base_model_rels + 37), 4),
            # Micro recall bounds at reference dedup ratio (+19 rels -> 82 rels)
            "micro_plus19_all_missed": round(found / (n_base_model_rels + 19), 4),
            "micro_plus19_all_found": round((found + 19) / (n_base_model_rels + 19), 4),
            # Micro recall bounds at sample-observed hit rate (1/5 = 20% for the 7 tools that caught FreeArt3D, 0% for hts/operational)
            # Macro recall bounds if +6 new model repos (sample rate: 29 -> 35 repos) and 0 vs 1 recall on new repos
            "macro_plus6repos_all_missed": round(num / (n_base_model_repos + 6), 4),
            "macro_plus6repos_all_found": round((num + 6) / (n_base_model_repos + 6), 4),
            # Extreme macro recall if +12 new model repos (29 -> 41 repos)
            "macro_plus12repos_all_missed": round(num / (n_base_model_repos + 12), 4),
            "macro_plus12repos_all_found": round((num + 12) / (n_base_model_repos + 12), 4),
        }

    # Check if uniform all-missed or uniform all-found changes ranking (mathematically monotonic, verify explicitly!)
    rank_micro_base = sorted(aibom_codes, key=lambda t: (-baseline_model[t]["micro_recall"], t))
    rank_micro_p37_miss = sorted(aibom_codes, key=lambda t: (-extrap_model_bounds[t]["micro_plus37_all_missed"], t))
    rank_micro_p37_hit = sorted(aibom_codes, key=lambda t: (-extrap_model_bounds[t]["micro_plus37_all_found"], t))
    rank_macro_p6_miss = sorted(aibom_codes, key=lambda t: (-extrap_model_bounds[t]["macro_plus6repos_all_missed"], t))
    rank_macro_p6_hit = sorted(aibom_codes, key=lambda t: (-extrap_model_bounds[t]["macro_plus6repos_all_found"], t))

    # Dataset note: 0 of 6 corrected sites in human check were datasets! Still check worst-case if dataset sites
    # were proportional to dataset share of UND+DISPUTED (~80/710 = 11.3% -> ~4 sites, ~2-4 rels, ~1-2 repos)
    und_dataset_share = sum(1 for s in und if s["type"] == "dataset") / len(und)
    est_ds_extra_sites = round(extra_sites_total * und_dataset_share)  # ~4
    extrap_dataset_bounds: dict[str, dict[str, Any]] = {}
    for t in aibom_codes:
        bd = baseline_dataset[t]
        num = bd["macro_numerator"]
        found = bd["found_relations"]
        extrap_dataset_bounds[t] = {
            "label": code_label[t],
            "baseline_macro_14repos": round(bd["macro_recall"], 4),
            "baseline_micro_32rels": round(bd["micro_recall"], 4),
            "micro_plus4_all_missed": round(found / (n_base_dataset_rels + est_ds_extra_sites), 4),
            "micro_plus4_all_found": round((found + est_ds_extra_sites) / (n_base_dataset_rels + est_ds_extra_sites), 4),
            "macro_plus2repos_all_missed": round(num / (n_base_dataset_repos + 2), 4),
            "macro_plus2repos_all_found": round((num + 2) / (n_base_dataset_repos + 2), 4),
        }

    # Also check how many of the 7 tools' confirmed-outside-reference records (from audit_summary.json)
    # sit at eligible undetermined sites — that is the DIRECT empirical upper bound on how many extra hits
    # each tool could EVER gain from undetermined sites!
    asum = json.loads((A / "audit_summary.json").read_text())
    confirmed_outside_by_tool: Counter[str] = Counter()
    confirmed_at_und_by_tool: Counter[str] = Counter()
    for c in asum["confirmed_residual_not_in_reference"]:
        for t in c["tools"]:
            confirmed_outside_by_tool[t] += 1
            if c["evidence_line_at_eligible_undetermined_site"]:
                confirmed_at_und_by_tool[t] += 1

    return {
        "sources": [
            "data/v2/exp005_study_analysis/reference/sites.json",
            "data/v2/exp005_study_analysis/reference/site_provenance.json",
            "data/v2/exp005_study_analysis/bundle/outputs.json",
            "data/v2/exp005_study_analysis/analysis/inventory_T01..T15.json",
            "data/v2/exp005_study_analysis/audit_summary.json",
            "experiments/EXP-2026-005/human_check/sample.json",
            "experiments/EXP-2026-005/human_check/results/sensitivity.json",
            "experiments/EXP-2026-005/human_check/results/review_sheet_filled.csv",
            "experiments/EXP-2026-005/human_check/results/reference_error_rate.json",
        ],
        "rq1_dual_definition": rq1,
        "rq2_human_check_sensitivity": {
            "human_check_extrapolation": {
                "reference_determined_sites": hc_sens["reference"]["determined"],
                "corrected_determined_sites": hc_sens["corrected"]["determined"],
                "extra_determined_sites_estimated": round(extra_sites_total, 2),
                "from_disputed_stratum": round(extra_sites_disputed, 2),
                "from_und_stratum": round(extra_sites_und, 2),
                "reference_undetermined_share": hc_sens["reference"]["undetermined_share"],
                "corrected_undetermined_share": hc_sens["corrected"]["undetermined_share"],
                "sample_corrected_sites_count": 6,
                "sample_corrected_sites_all_models": True,
                "sample_corrected_new_unique_model_relations": 5,
                "sample_corrected_new_model_repos": 1,
                "locked_ref_determined_model_sites": det_model_sites,
                "locked_ref_determined_dataset_sites": det_dataset_sites,
                "locked_ref_model_rels_per_site": round(model_rels_per_site, 4),
                "sample_new_rels_per_site": round(sample_new_rels_per_site, 4),
                "und_dataset_site_share": round(und_dataset_share, 4),
                "weighted_site_error_rate": round(hc_err["weighted"]["sites"]["rate"], 4),
            },
            "sample_verified_correction_details": [
                {
                    "repo": repo,
                    "model_id": mid,
                    "tools_emitting_exact_canonical": sorted(
                        t for t in aibom_codes if mid in emitted_model.get((t, repo), set())
                    ),
                }
                for repo, mid in hc_added_models
            ],
            "sample_verified_model_recall": sample_corr_model,
            "sample_verified_ranking_unchanged": base_rank_model == sc_rank_model,
            "baseline_model_ranking": [code_label[t] for t in base_rank_model],
            "sample_corrected_model_ranking": [code_label[t] for t in sc_rank_model],
            "population_extrapolated_model_bounds": extrap_model_bounds,
            "population_extrapolated_model_ranking_unchanged_uniform": (
                rank_micro_base == rank_micro_p37_miss == rank_micro_p37_hit
                and base_rank_model == rank_macro_p6_miss == rank_macro_p6_hit
            ),
            "population_extrapolated_dataset_bounds": extrap_dataset_bounds,
            "empirical_confirmed_outside_ref_by_tool": {
                code_label[t]: {
                    "all_confirmed_outside_ref": confirmed_outside_by_tool[t],
                    "at_eligible_undetermined_site": confirmed_at_und_by_tool[t],
                }
                for t in aibom_codes
            },
        },
    }


# ---------------------------------------------------------------------------
# Item 4: RQ3 Output Audit Breakdown (Out-of-scope AI vs True noise) + type split
# ---------------------------------------------------------------------------
# Exact verified non-AI short-token repos (verified against frozen source files):
#   - declare-lab__HyperTTS: text/pinyin.py ("o1", "o3" are Mandarin pinyin tones)
#   - reactive-systems__ml2: configs/ltl-syn & ml2/ltl ("o1", "o3" are LTL output propositions)
NON_AI_O1_O3_REPOS = {"declare-lab__HyperTTS", "reactive-systems__ml2"}

HOSTED_MODEL_RE = re.compile(
    r"^(?:"
    r"gpt-[0-9]|gpt-4|gpt-3|gpt-5|gpt-image|gpt-oss|gpt-j|"
    r"claude-|gemini-|text-embedding-|omni-moderation-|"
    r"mistral-|mixtral-|deepseek-|phi-[0-9]|"
    r"o1(-mini|-preview)?$|o3(-mini|-pro|-mini-chat)?$|o4-mini$"
    r")",
    re.I,
)

NONHUB_OR_BARE_OPEN_MODEL_RE = re.compile(
    r"^(?:"
    r"efficientnet-|bert-base|bert-large|roberta-|distilbert-|albert-|camembert-|"
    r"gpt2(-medium|-large|-xl)?$|t5-(small|base|large|3b|11b)|flan-t5-|"
    r"all-minilm-|clip-vit-|wav2vec2-|whisper-|qwen[0-9]|qwen-|llama-?[0-9]|"
    r"xlmr|mbart50|gottbert-|wmt1[4-9]\.|paraphraser\.|"
    r"bge-"
    r")",
    re.I,
)

HOSTED_PROVIDER_PREFIX_RE = re.compile(
    r"^(?:openai|anthropic|gemini|bedrock|vertex|cohere|mistral|ollama|groq|deepseek|xai)/"
    r"(?:gpt-|claude-|gemini-|text-|mistral-|llama|o1|o3|o4)",
    re.I,
)

AI_LIB_OR_PROVIDER_EXACT = {
    "transformers",
    "diffusers",
    "huggingface-hub",
    "huggingface_hub",
    "sentence-transformers",
    "sentence_transformers",
    "openai",
    "anthropic",
    "vllm",
    "langchain",
    "langchain-core",
    "langchain_core",
    "langchain-community",
    "langchain_community",
    "langchain-openai",
    "langgraph",
    "google-generativeai",
    "google-cloud-aiplatform",
    "google-genai",
    "litellm",
    "ollama",
    "replicate",
    "chromadb",
    "together",
    "cohere",
    "groq",
    "torch",
    "pytorch",
    "timm",
    "peft",
    "accelerate",
    "tiktoken",
    "faiss",
    "pinecone",
    "weaviate",
    "qdrant",
    "milvus",
    "huggingface transformers",
    "huggingface transformers model",
    "aws bedrock",
    "google ai",
    "azure openai",
    "together ai",
    "vertex ai",
    "google vertex ai",
    "anthropic claude",
    "openai api",
    "spacy",
    "tensorflow",
    "keras",
    "jax",
    "flax",
    "onnxruntime",
    "triton",
    "deepspeed",
    "ray",
    "mlflow",
    "wandb",
    "datasets",  # only when NOT aibomgen-cli URL fragment (handled in classifier)
}

HYPERPARAM_OR_CONFIG_EXACT = {
    "temperature",
    "weight_decay",
    "top_p",
    "top_k",
    "max_tokens",
    "max_new_tokens",
    "max_output_tokens",
    "learning_rate",
    "system-prompt",
    "prompt-template",
    "reasoning_effort",
    "response_format",
    "gradient_accumulation_steps",
    "num_train_epochs",
    "n_epochs",
    "num_ctx",
    "per_device_train_batch_size",
    "context_window",
    "max_grad_norm",
    "max_context_length",
    "warmup_ratio",
    "batch_size",
    "seed",
    "dropout",
    "lr",
    "epochs",
}

WEIGHT_EXTS = (".pth", ".pt", ".gguf", ".onnx", ".safetensors", ".ckpt", ".bin")
GENERIC_FILE_EXTS = (
    ".py",
    ".sh",
    ".bat",
    ".json",
    ".jsonl",
    ".csv",
    ".tsv",
    ".parquet",
    ".txt",
    ".md",
    ".rst",
    ".yml",
    ".yaml",
    ".toml",
    ".jinja",
    ".html",
    ".pkl",
    ".npy",
    ".npz",
    ".h5",
    ".obj",
    ".tar.gz",
    ".tar.bz2",
    ".zip",
)

CODE_IDENT_EXACT = {
    "str",
    "int",
    "float",
    "bool",
    "dict",
    "list",
    "tuple",
    "set",
    "none",
    "any",
    "union",
    "optional",
    "callable",
    "iterable",
    "sequence",
    "mapping",
    "nn.module",
    "torch.nn.module",
    "pretrainedmodel",
    "transformers.pretrainedmodel",
    "return",
    "raise",
    "pass",
    "yield",
    "import",
    "from",
    "def",
    "class",
    "self",
    "cls",
    "args",
    "kwargs",
    "param",
    "model",
    "models",
    "the",
    "this",
    "test",
    "train",
    "valid",
    "data",
    "json",
    "csv",
    "text",
    "unknown",
    "load_dataset",
    "pretrained",
    "generator",
    "reward",
    "common",
    "tests",
    "top",
    "mapping",
    "makefile",
    "lm",
    "lora",
    "diffusion",
}


def classify_invalid_record(r: dict[str, Any], tag: str) -> tuple[str, str]:
    """Classify one invalid emitted record into (bucket, subcategory).

    Returns:
      bucket: 'out_of_scope_ai' | 'true_noise'
      subcategory: fine-grained verifiable cause
    """
    tool = r["tool"]
    repo = r["repo"]
    idn = r["identity"]
    raw = r.get("raw_id")
    s = idn if isinstance(idn, str) and idn else (raw if isinstance(raw, str) else "")
    s_strip = s.strip()
    sl = s_strip.lower()

    # 1. Mis-recorded real Hub entities (wrong_type or case-altered 'other' from LLM audit)
    if tag in ("wrong_type", "other"):
        return "true_noise", "misrecorded_hub_entity"

    # 2. LLM-audited non_hub_string
    if tag == "non_hub_string":
        if HOSTED_PROVIDER_PREFIX_RE.match(s_strip):
            return "out_of_scope_ai", "hosted_or_nonhub_model"
        return "true_noise", "non_hub_url_path_or_markdown"

    # 3. Tool-specific structured outputs:
    # hts-aibom (T09) emits generic rule names in malformed records
    if tool == "T09" and tag == "malformed":
        return "true_noise", "detection_rule_name"

    # Trusera --deep (T14) and default (T15) structured raw labels
    if tool in ("T14", "T15") and tag == "malformed":
        if sl.startswith("model reference:"):
            ref_m = s_strip.split(":", 1)[1].strip()
            if ref_m.lower() in ("o1", "o3") and repo in NON_AI_O1_O3_REPOS:
                return "true_noise", "short_token_false_positive"
            if HOSTED_MODEL_RE.match(ref_m) or NONHUB_OR_BARE_OPEN_MODEL_RE.match(ref_m):
                return "out_of_scope_ai", "hosted_or_nonhub_model"
            return "out_of_scope_ai", "hosted_or_nonhub_model"
        if "(import:" in sl or "api call:" in sl or sl in AI_LIB_OR_PROVIDER_EXACT:
            return "out_of_scope_ai", "ai_library_or_provider"
        if sl.startswith("huggingface api key") or "{" in s_strip or sl.startswith("path/to/"):
            return "true_noise", "non_hub_url_path_or_markdown"
        if "/" in s_strip:
            return "true_noise", "non_hub_url_path_or_markdown"
        # Check remaining T14 malformed strings (e.g. provider/framework names)
        if any(k in sl for k in ("openai", "anthropic", "huggingface", "bedrock", "vertex", "langchain", "langgraph", "ollama", "google ai", "azure", "cohere", "replicate", "together", "vllm", "mistral", "gemini", "claude", "groq", "deepseek", "chromadb", "pinecone", "weaviate", "qdrant", "milvus", "litellm", "tiktoken")):
            return "out_of_scope_ai", "ai_library_or_provider"
        return "true_noise", "other_false_positive"

    # Short token o1 / o3 check (verified against frozen checkouts!)
    if sl in ("o1", "o3"):
        if repo in NON_AI_O1_O3_REPOS:
            return "true_noise", "short_token_false_positive"
        return "out_of_scope_ai", "hosted_or_nonhub_model"

    # Syntax-corrupted malformed strings (trailing parens, inline comments, quotes) -> true noise
    if tag == "malformed" and any(ch in s_strip for ch in ('"', "#", ")", "{", "}")):
        return "true_noise", "other_false_positive"

    # Python CamelCase class names like Qwen35Model -> code identifier
    if re.match(r"^[A-Z][A-Za-z0-9]*(Model|Config|Tokenizer|Pipeline|Processor|Encoder|Decoder)$", s_strip):
        return "true_noise", "code_identifier_or_type"

    # Hosted commercial/API models
    if HOSTED_MODEL_RE.match(s_strip):
        return "out_of_scope_ai", "hosted_or_nonhub_model"

    # Local model weight files (.pth, .pt, .gguf, .onnx, .safetensors, .ckpt)
    if any(sl.endswith(ext) for ext in WEIGHT_EXTS) and "/" not in s_strip:
        return "out_of_scope_ai", "local_weight_file"

    # Non-Hub / bare open-weight model names (not already caught as repo legacy_alias)
    if NONHUB_OR_BARE_OPEN_MODEL_RE.match(s_strip):
        # Tarballs like wmt19.*.tar.gz are weight archives; bare names like efficientnet-b0 are non-Hub models
        if any(sl.endswith(ext) for ext in (".tar.gz", ".tar.bz2")):
            return "out_of_scope_ai", "local_weight_file"
        return "out_of_scope_ai", "hosted_or_nonhub_model"

    # AI libraries, SDKs, frameworks & hosted providers
    if sl in AI_LIB_OR_PROVIDER_EXACT:
        # Exception: in aibomgen-cli (T01), 'datasets' comes from huggingface.co/datasets URL fragments!
        if tool == "T01" and sl == "datasets":
            return "true_noise", "non_hub_url_path_or_markdown"
        return "out_of_scope_ai", "ai_library_or_provider"
    # Trusera emits boto3 as AWS AI/Bedrock SDK provider
    if tool in ("T14", "T15") and sl == "boto3":
        return "out_of_scope_ai", "ai_library_or_provider"

    # Hyperparameters / config knobs
    if sl in HYPERPARAM_OR_CONFIG_EXACT:
        return "true_noise", "hyperparameter_or_config"

    # Scripts & generic non-weight files
    if any(sl.endswith(ext) for ext in GENERIC_FILE_EXTS):
        return "true_noise", "script_or_generic_file"

    # Code identifiers / Python types / generic words
    if sl in CODE_IDENT_EXACT:
        return "true_noise", "code_identifier_or_type"

    # Non-Hub URL/path fragments (e.g. aibomgen-cli 'spaces', 'papers', 'docs', 'blog', 'collections', paths with '/')
    if "/" in s_strip or sl in ("spaces", "papers", "docs", "blog", "collections", "new-space", "models"):
        return "true_noise", "non_hub_url_path_or_markdown"

    # Anything remaining (e.g. cdxgen arbitrary Python identifiers/class names, DeltaCodec corpus prose words,
    # aibomgen-cli bare org names like 'meta-llama'/'nvidia'/'google' from truncated URLs)
    if tool in ("T05", "T07"):
        return "true_noise", "code_identifier_or_type"
    if tool == "T01":
        return "true_noise", "non_hub_url_path_or_markdown"
    return "true_noise", "other_false_positive"


def compute_item4_rq3_audit(
    sites: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    tool_codes: dict[str, str],
) -> dict[str, Any]:
    decisions = [json.loads(x) for x in (A / "audit_decisions.jsonl").read_text().splitlines() if x.strip()]
    dmap = {(d["repo"], d["type"], d["identity"]): d for d in decisions}
    refids = {(s["repo"], s["type"], i["id"]) for s in sites if s["eligible"] and s["determined"] for i in s["identities"]}

    alias_reasons: dict[str, list[str]] = defaultdict(list)
    for s in sites:
        if s["eligible"] and not s["determined"] and (s.get("reason") or "").lower().startswith("ambiguous alias"):
            alias_reasons[s["repo"]].append(s["reason"])
    stop = {"the", "model"}

    def label_rec(r: dict[str, Any]) -> tuple[str, str]:
        idn = r["identity"]
        if not isinstance(idn, str) or not idn or not r["canonical"]:
            if (
                isinstance(idn, str)
                and idn
                and not r["canonical"]
                and "/" not in idn
                and idn.lower() not in stop
                and any(whole_token(idn, reason) for reason in alias_reasons[r["repo"]])
            ):
                return "legacy_alias", "legacy_alias"
            if not isinstance(idn, str) or not idn:
                return "invalid", "malformed"
            return "invalid", "malformed_or_noncanonical"
        if (r["repo"], r["type"], idn) in refids:
            return "confirmed", "matches_locked_reference"
        d = dmap[(r["repo"], r["type"], idn)]
        return d["decision"], d["reason_tag"]

    # Cross-check exact totals against paper/tosem/tables/audit.tex!
    aibom_codes = [tool_codes[r] for r, _ in AIBOM_RECIPES]
    control_codes = [tool_codes[r] for r, _ in CONTROL_RECIPES]
    supp_code = tool_codes[SUPPLEMENTARY_RECIPE[0]]
    paper_codes = aibom_codes + control_codes
    all_codes = paper_codes + [supp_code]
    code_label = {tool_codes[r]: lab for r, lab in AIBOM_RECIPES + CONTROL_RECIPES + [SUPPLEMENTARY_RECIPE]}

    per_tool: dict[str, Any] = {}
    totals_by_group = {
        "aibom_9": Counter(),
        "paper_14": Counter(),
        "paper_13_excl_t01": Counter(),
        "all_15": Counter(),
    }

    by_tool_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in outputs:
        by_tool_records[r["tool"]].append(r)

    for t in all_codes:
        recs_t = by_tool_records[t]
        overall_dec = Counter()
        by_type_dec = {"model": Counter(), "dataset": Counter()}
        inv_bucket = Counter()
        inv_subcat = Counter()
        inv_by_type_bucket = {"model": Counter(), "dataset": Counter()}
        sample_out_of_scope = Counter()
        sample_true_noise = Counter()

        for r in recs_t:
            dec, tag = label_rec(r)
            ty = r["type"]
            overall_dec[dec] += 1
            by_type_dec[ty][dec] += 1
            if dec == "invalid":
                bucket, subcat = classify_invalid_record(r, tag)
                inv_bucket[bucket] += 1
                inv_subcat[subcat] += 1
                inv_by_type_bucket[ty][bucket] += 1
                disp = r["identity"] if r["identity"] else f"<RAW:{r.get('raw_id')}>"
                if bucket == "out_of_scope_ai":
                    sample_out_of_scope[disp] += 1
                else:
                    sample_true_noise[disp] += 1

        tot = sum(overall_dec.values())
        n_inv = overall_dec["invalid"]
        n_oos = inv_bucket["out_of_scope_ai"]
        n_noise = inv_bucket["true_noise"]
        assert n_oos + n_noise == n_inv

        per_tool[t] = {
            "label": code_label[t],
            "role": "aibom" if t in aibom_codes else ("control" if t in control_codes else "supplementary"),
            "total": tot,
            "confirmed": overall_dec["confirmed"],
            "unsubstantiated": overall_dec["unsubstantiated"],
            "invalid": n_inv,
            "legacy_alias": overall_dec["legacy_alias"],
            "invalid_out_of_scope_ai": n_oos,
            "invalid_out_of_scope_ai_pct_of_total": round(100.0 * n_oos / tot, 1) if tot else 0.0,
            "invalid_out_of_scope_ai_pct_of_invalid": round(100.0 * n_oos / n_inv, 1) if n_inv else 0.0,
            "invalid_true_noise": n_noise,
            "invalid_true_noise_pct_of_total": round(100.0 * n_noise / tot, 1) if tot else 0.0,
            "invalid_true_noise_pct_of_invalid": round(100.0 * n_noise / n_inv, 1) if n_inv else 0.0,
            "invalid_subcategories": dict(inv_subcat.most_common()),
            "by_type": {
                ty: {
                    "total": sum(by_type_dec[ty].values()),
                    "confirmed": by_type_dec[ty]["confirmed"],
                    "unsubstantiated": by_type_dec[ty]["unsubstantiated"],
                    "invalid": by_type_dec[ty]["invalid"],
                    "legacy_alias": by_type_dec[ty]["legacy_alias"],
                    "invalid_out_of_scope_ai": inv_by_type_bucket[ty]["out_of_scope_ai"],
                    "invalid_true_noise": inv_by_type_bucket[ty]["true_noise"],
                }
                for ty in ("model", "dataset")
            },
            "top_out_of_scope_ai_strings": sample_out_of_scope.most_common(10),
            "top_true_noise_strings": sample_true_noise.most_common(10),
        }

        for grp, members in [
            ("aibom_9", aibom_codes),
            ("paper_14", paper_codes),
            ("paper_13_excl_t01", [c for c in paper_codes if c != "T01"]),
            ("all_15", all_codes),
        ]:
            if t in members:
                totals_by_group[grp]["total"] += tot
                totals_by_group[grp]["confirmed"] += overall_dec["confirmed"]
                totals_by_group[grp]["unsubstantiated"] += overall_dec["unsubstantiated"]
                totals_by_group[grp]["invalid"] += n_inv
                totals_by_group[grp]["legacy_alias"] += overall_dec["legacy_alias"]
                totals_by_group[grp]["invalid_out_of_scope_ai"] += n_oos
                totals_by_group[grp]["invalid_true_noise"] += n_noise
                for ty in ("model", "dataset"):
                    totals_by_group[grp][f"{ty}_total"] += sum(by_type_dec[ty].values())
                    totals_by_group[grp][f"{ty}_confirmed"] += by_type_dec[ty]["confirmed"]
                    totals_by_group[grp][f"{ty}_unsubstantiated"] += by_type_dec[ty]["unsubstantiated"]
                    totals_by_group[grp][f"{ty}_invalid"] += by_type_dec[ty]["invalid"]
                    totals_by_group[grp][f"{ty}_legacy_alias"] += by_type_dec[ty]["legacy_alias"]

    assert totals_by_group["paper_14"]["total"] == 12337
    assert totals_by_group["all_15"]["total"] == 12391

    return {
        "sources": [
            "data/v2/exp005_study_analysis/bundle/outputs.json",
            "data/v2/exp005_study_analysis/bundle/sites.json",
            "data/v2/exp005_study_analysis/audit_decisions.jsonl",
            "data/v2/exp005_study_analysis/audit_summary.json",
            "data/v2/exp005_local/study-1/aibomgen-cli_default/<repo>/src (o1/o3 context verification)",
        ],
        "classification_rules_note": (
            "Out-of-scope AI component = valid AI entity outside canonical Hugging Face Hub namespace/name scope: "
            "(1) hosted/commercial API or bare non-Hub model identifiers (excluding verified non-AI short tokens o1/o3 in "
            "declare-lab/HyperTTS [pinyin] and reactive-systems/ml2 [LTL propositions]), "
            "(2) AI libraries/SDKs/frameworks/hosted providers (excluding aibomgen-cli's huggingface.co/datasets URL fragment), "
            "(3) local model weight files (.pth/.pt/.gguf/.onnx/.safetensors/.ckpt). "
            "True noise = detection rule names, non-Hub URLs/paths/Markdown tokens, Python code identifiers/types, "
            "hyperparameters/config keys, scripts/generic non-weight files, mis-recorded Hub entities (wrong_type/case-altered), "
            "and other false positives."
        ),
        "totals_by_group": {k: dict(v) for k, v in totals_by_group.items()},
        "per_tool": per_tool,
    }


# ---------------------------------------------------------------------------
# Item 5: Generator selection funnel & ecosystem metadata
# ---------------------------------------------------------------------------
def compute_item5_generator_funnel() -> dict[str, Any]:
    census = [json.loads(ln) for ln in (EXP002 / "census_documentation.jsonl").open() if ln.strip()]
    elig = json.loads((EXP002 / "analysis/eligibility.json").read_text())

    # Map eligibility role from eligibility.json if available
    role_by_tool: dict[str, str] = {}
    for row in elig.get("repository_input_track", []):
        role_by_tool[row["tool"]] = row.get("role", "")

    entries = []
    role_counts = Counter()
    for c in census:
        tool_name = c["tool"]
        role = role_by_tool.get(tool_name)
        if not role:
            tr = (c.get("track") or "").lower()
            if "negative control" in tr:
                role = "control"
            elif "runtime" in tr:
                role = "excluded: runtime_track"
            elif "other contract" in tr:
                role = "excluded: other_contract"
            else:
                role = c.get("track", "unknown")
        role_counts[role] += 1

        def verdict(field: str) -> str:
            v = c.get(field)
            if isinstance(v, dict):
                return str(v.get("verdict", ""))
            return str(v or "")

        entries.append(
            {
                "tool": tool_name,
                "group": c.get("group"),
                "repo_url": c.get("repo_url"),
                "stars_at_census": c.get("stars"),
                "licence_spdx": c.get("licence_spdx"),
                "pin": c.get("pin"),
                "release": c.get("release"),
                "head_sha": (c.get("head_sha") or "")[:12],
                "track": c.get("track"),
                "role": role,
                "c1_open_source": verdict("criterion_1_open_source_research_licence"),
                "c2_installable": verdict("criterion_2_installable_without_account"),
                "c3_local_source_tree": verdict("criterion_3_accepts_local_source_tree"),
                "c4_distinguishable_ai_bom": verdict("criterion_4_distinguishable_model_or_dataset_components"),
                "input_contract": (c.get("input_contract") or "")[:240],
                "output_formats": c.get("output_formats"),
                "detection_method": c.get("detection_method"),
            }
        )

    # Note unique GitHub repositories vs entries (cdxgen and syft appear twice in census: AI mode + default control)
    unique_urls = sorted({e["repo_url"] for e in entries if e["repo_url"]})

    return {
        "sources": [
            "experiments/EXP-2026-002/census_documentation.jsonl",
            "experiments/EXP-2026-002/analysis/eligibility.json",
            "experiments/EXP-2026-002/analysis/eligibility.md",
            "experiments/EXP-2026-005/prep/generator_inclusion.md",
        ],
        "census_date_utc": census[0].get("census_timestamp_utc"),
        "census_revision2_utc": census[0].get("revision2_timestamp_utc"),
        "funnel_summary": {
            "total_census_entries": len(entries),
            "unique_tool_urls": len(unique_urls),
            "role_counts": dict(role_counts),
            "study_included_aibom_tools": 7,
            "study_included_aibom_configurations": 9,
            "study_included_controls": 5,
            "study_supplementary_not_counted": "akumar0205/AIBOM (source-run adaptation; failed C2 documented install)",
            "study_diagnostic_excluded": "Cisco AI Defense aibom (1.10.0; requires mandatory LLM, self-hosted Ollama failed/timed out with 0/15 agentic verdicts)",
            "excluded_repository_input_candidates": [
                "Drako Agent-BOM (excluded C1: Business Source License 1.1, not open source)",
                "safedep xbom (excluded C4: emits only CycloneDX library/application components)",
                "Snyk snyk aibom (excluded C1/C2: commercial product)",
                "akumar0205/AIBOM default install (excluded C2: 20/20 build_failed through documented install; kept as supplementary source-run only)",
                "Cisco AI Defense aibom (diagnostic only: mandatory LLM, self-hosted path produced 0/15 agentic verdicts)",
            ],
            "excluded_non_repo_input_contracts": [
                "ALOHA (Hub model ID input)",
                "OWASP AIBOM Generator (Hub model ID input)",
                "Google k8s-aibom (Kubernetes cluster input)",
                "AIGen (MLflow tracking server + remote sources)",
                "AIBoMGen platform v1 (managed training platform)",
                "roar / treqs (runtime track candidate, blocked by hosted-service dependency)",
                "kriskimmerle/aibom (model weight/manifest inspection only, C4 unclear; not counted)",
            ],
        },
        "entries": entries,
    }


# ---------------------------------------------------------------------------
# Item 6: 120-repo execution pilot provenance (EXP-2026-004)
# ---------------------------------------------------------------------------
def compute_item6_pilot_provenance() -> dict[str, Any]:
    walk_meta_path = EXP004 / "walk/walk_order_meta.json"
    walk_meta = json.loads(walk_meta_path.read_text()) if walk_meta_path.exists() else {}

    # Parse prefix-pooled.tsv and prefix-level-pooled.tsv if present
    def read_tsv(path: Path) -> list[dict[str, str]]:
        if not path.exists():
            return []
        with path.open() as f:
            return list(csv.DictReader(f, delimiter="\t"))

    prefix_pooled = read_tsv(EXP004 / "analysis/prefix-pooled.tsv")
    prefix_level_pooled = read_tsv(EXP004 / "analysis/prefix-level-pooled.tsv")
    prefix_cells = read_tsv(EXP004 / "analysis/prefix-cells.tsv")

    return {
        "sources": [
            "experiments/EXP-2026-004/design.md",
            "experiments/EXP-2026-004/results.md",
            "experiments/EXP-2026-004/walk/walk_order_meta.json",
            "experiments/EXP-2026-004/analysis/prefix-pooled.tsv",
            "experiments/EXP-2026-004/analysis/prefix-level-pooled.tsv",
            "experiments/EXP-2026-004/analysis/prefix-cells.tsv",
        ],
        "nomination_pool": {
            "source_file": "EXP-2026-003/pilot/pool.jsonl (after 20 calibration + 24 pilot exclusions)",
            "pool_size": 54836,
            "composition_note": (
                "Nomination set (not the SEART-GHS frame): union of top 2,000 starred repos with a loading sink "
                "and GitHub code-search drains in a 3,139-3,438 byte file-size window."
            ),
            "stratification": "12 cells = 4 library families (diffusers, sentence-transformers/peft, datasets, transformers) x 3 star bands ([0,10), [10,100), [100,inf))",
            "walk_order_meta": walk_meta,
        },
        "estimation_prefix": {
            "size": 120,
            "allocation": "10 repositories per cell across 12 cells, uniformly permuted with drand public randomness",
            "screening_funnel": {
                "S1_retrievable": {"count": "120/120", "weighted_share": "100.00%"},
                "S2_qualifying_complete_command": {
                    "count": "51/120",
                    "weighted_share": "41.16%",
                    "ci95": "[26.62%, 55.70%]",
                    "losses": 69,
                },
                "S3_no_documented_blocker": {
                    "count": "30/120",
                    "weighted_share": "22.92%",
                    "ci95": "[10.95%, 34.88%]",
                    "losses": 21,
                    "blocker_types": "credentials/gated artifacts, GPU/memory exceeding sandbox, or non-public data",
                },
                "interpreter_scope_loss": 1,
            },
            "execution_protocol": {
                "environment": "Sandboxed CPU-only HPC containers (CETUS): 4 CPUs, 2048 MB scenario memory (extended for PyTorch rule), 3600 s build + 3600 s run wall-clock caps, 8 GB download cap",
                "levels": "L0 = documented install/command as-is (A1-A5 adaptations only); L1 = closed-list environment-only repairs (undeclared imports, yanked pins; Hub libraries never altered)",
            },
            "execution_funnel": {
                "L0_E1_env_built": {"count": "10-12/120", "weighted_share": "8.76%-11.69%"},
                "L0_E2_scenario_started": {"count": "10-12/120", "weighted_share": "8.76%-11.69%"},
                "L0_E3_hub_resolved_load": {
                    "count": "1-3/120 (1 confirmed: ritabratamaiti/AnyModal; 2 unresolved: a015 capture defect, a030 unestablished env translation)",
                    "weighted_share": "0.04%-2.97%",
                    "ci95_envelope": "[0.00%, 8.11%]",
                },
                "L1_E1_env_built": {"count": "2/120", "weighted_share": "0.72%"},
                "L1_E2_scenario_started": {"count": "2/120", "weighted_share": "0.72%"},
                "L1_E3_hub_resolved_load": {"count": "0/120", "weighted_share": "0.00%"},
                "closed_execution_outcomes": {
                    "static_exclusions": 90,
                    "interpreter_scope_loss_py36": 1,
                    "execution_losses": 24,
                    "build_tmp_store_censor": 1,
                    "completed_zero_hub_loads_E2": 1,
                    "confirmed_E3": 1,
                    "unresolved": 2,
                },
                "execution_loss_causes": (
                    "Missing native system libraries (libGL, libxcb), missing C/CUDA compilers (llama-cpp-python, flash-attn, pytrec_eval), "
                    "unresolvable/conflicting version pins (timm, torch, autoawq, sklearn stub), unavailable GPU/Triton/Docker, "
                    "and missing local inputs/datasets or script-path mismatches."
                ),
            },
            "source_b_external_benchmarks": {
                "SUPER": "45 repos -> 28 S2 -> 21 S3 -> 0 confirmed E3 (bounds 0-4 L0, 0-3 L1)",
                "ML_Bench": "18 repos -> 8 S2 -> 5 S3 -> 0 confirmed E3 (bounds 0 L0, 0-1 L1)",
            },
            "raw_tsv_rows": {
                "prefix_pooled_count": len(prefix_pooled),
                "prefix_level_pooled_count": len(prefix_level_pooled),
                "prefix_cells_count": len(prefix_cells),
            },
        },
    }


# ---------------------------------------------------------------------------
# Markdown report renderer
# ---------------------------------------------------------------------------
def render_markdown(facts: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# TOSEM Revision Facts & Supplementary Statistics")
    lines.append("")
    lines.append(
        "Generated deterministically by `paper/tosem/scripts/compute_revision_stats.py` from locked local study artifacts. "
        "Machine-readable counterpart: `architecture-review/tosem_revision_facts.json`."
    )
    lines.append("")

    # --- Item 1 ---
    i1 = facts["item1_subjects_and_attrition"]
    lines.append("## 1. Subject Characteristics (89 Analysed) & Attrition Analysis (8 Missing vs. 89 Analysed)")
    lines.append("")
    lines.append(
        f"- **Cohort**: 97 screen-positive repositories = **89 analysed** + **8 missing** "
        f"({i1['counts']['missing_by_kind'].get('annotation_failure', 0)} annotation-stage failures, "
        f"{i1['counts']['missing_by_kind'].get('apfs_materialisation_failure', 0)} APFS case-collision materialisation failure, "
        f"{i1['counts']['missing_by_kind'].get('checkout_failure', 0)} checkout failure)."
    )
    cat = i1["analysed_89_categorical"]
    lines.append(
        f"- **89 analysed categorical profile**: Star bands = `{cat['star_bands']}`; "
        f"Archived = `{cat['archived_count']}/89`; Primary library strata = `{cat['primary_library_strata']}`; "
        f"`lastCommit` years = `{cat['last_commit_years']}`."
    )
    lines.append("")
    lines.append("### 1a. Attrition Comparison: 89 Analysed vs. 8 Missing (and vs. 6 Annotation-Stage Failures)")
    lines.append("")
    lines.append(
        "| Metric | 89 Analysed Median (IQR) [Min, Max] | 8 Missing Median (IQR) [Min, Max] | MW-U p (89 vs 8) | Cliff's δ (8 vs 89) | 6 Annot. Fail Median (IQR) | MW-U p (89 vs 6) |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for m, d8 in i1["attrition_89_vs_8"].items():
        d6 = i1["attrition_89_vs_6_annotation_failures"][m]
        a = d8["analysed_89"]
        b = d8["missing_8"]
        mw8 = d8["mann_whitney_u"]
        c6 = d6["missing_6_annotation"]
        mw6 = d6["mann_whitney_u"]
        lines.append(
            f"| `{m}` | {a['median']:,.1f} ({a['iqr']:,.1f}) [{a['min']:,.0f}, {a['max']:,.0f}] "
            f"| {b['median']:,.1f} ({b['iqr']:,.1f}) [{b['min']:,.0f}, {b['max']:,.0f}] "
            f"| {mw8['p_value_two_sided']:.4f} | {mw8['cliffs_delta_missing_minus_analysed']:+.3f} "
            f"| {c6['median']:,.1f} ({c6['iqr']:,.1f}) | {mw6['p_value_two_sided']:.4f} |"
        )
    lines.append("")
    lines.append("### 1b. Per-Repository Detail for the 8 Missing Repositories")
    lines.append("")
    lines.append("| Repository | Loss Kind | Stars | SEART Total LOC | SEART Py LOC | Checkout Py LOC | Tracked Files | Tracked MB |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|")
    for m in i1["missing_8_detail"]:
        lines.append(
            f"| `{m['repo']}` | {m['loss_kind']} | {m['stars']:,} | {m['seart_code_lines']:,} | {m['seart_py_code_lines']:,} "
            f"| {m['checkout_py_nonempty_loc']:,} | {m['tracked_files']:,} | {m['tracked_bytes'] / 1e6:.2f} |"
        )
    lines.append("")
    lines.append("### 1c. SE Project Archetype Stratification (89 Analysed Repositories)")
    lines.append("")
    lines.append(
        "| Archetype | Repos (% of 89) | Elig. Repos | Elig. Sites | Det. Sites | Undet. Sites (%) | Ext. Input (%) | Legacy Alias (%) | Macro Repo Undet. (%) |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for k, a in i1["archetypes_89"].items():
        u_pct = f"{100 * a['pooled_undetermined_share']:.1f}%" if a["pooled_undetermined_share"] is not None else "—"
        e_pct = f"{100 * a['pooled_external_input_share']:.1f}%" if a["pooled_external_input_share"] is not None else "—"
        l_pct = f"{100 * a['pooled_legacy_alias_share']:.1f}%" if a["pooled_legacy_alias_share"] is not None else "—"
        m_pct = f"{100 * a['repo_macro_undetermined_share']:.1f}%" if a["repo_macro_undetermined_share"] is not None else "—"
        lines.append(
            f"| {a['label']} | {a['n_repos']} ({100 * a['share_of_89_repos']:.1f}%) | {a['n_eligible_repos']} "
            f"| {a['eligible_sites']} | {a['determined_sites']} | {a['undetermined_sites']} ({u_pct}) "
            f"| {a['external_input_sites']} ({e_pct}) | {a['legacy_alias_sites']} ({l_pct}) | {m_pct} |"
        )
    lines.append("")

    # --- Item 2 ---
    i2 = facts["item2_provenance"]
    lines.append("## 2. Verifiable Provenance Details (Plugging Manuscript Gaps)")
    lines.append("")
    sg = i2["seart_ghs"]
    lines.append(
        f"- **SEART-GHS export**: URL `{sg['url']}`, downloaded `{sg['download_start_utc']}`–`{sg['download_end_utc']}` "
        f"(HTTP `Date: {sg['http_date_header']}`, `{sg['content_disposition']}`), `{sg['bytes']:,}` bytes, "
        f"SHA-256 `{sg['sha256']}`; `{sg['records_total']:,}` records (`{sg['forks_excluded']:,}` forks + "
        f"`{sg['development_v_exclusions']}` dev/V exclusions -> `{sg['final_frame_size']:,}` frame repositories)."
    )
    dr = i2["drand"]
    lines.append(
        f"- **drand randomness beacon**: Round `{dr['round']}` (`{dr['url']}`, chain `{dr['chain_hash']}`), "
        f"registered `{dr['registration_timestamp_utc']}`, scheduled `{dr['scheduled_time_utc']}`, fetched `{dr['fetch_time_utc']}`; "
        f"randomness `{dr['randomness_hex']}`; derived seed `{dr['derived_seed_hex']}`."
    )
    av = i2["adapter_validation_models"]
    lines.append(
        f"- **Adapter validation models (Appendix C)**: Independent re-implementation from spec alone = **{av['independent_reimplementation_model']}**; "
        f"20% seeded raw-output check (30/150 cells) = **{av['sample_20pct_hand_check_model']}** "
        f"(frozen commit `{av['frozen_commit']}`; {av['development_cells_checked']})."
    )
    lines.append("- **Two failed AIBOM generator runs (Appendix D)**:")
    for fr in i2["failed_generator_runs_in_89"]["aibom_failed_runs"]:
        err_one_line = fr["exact_error"].replace("\n", " | ")
        lines.append(
            f"  - `{fr['tool_code']}` ({fr['configuration']}) on `{fr['repo']}` (`{fr['sha'][:12]}`): "
            f"`outcome={fr['outcome']}`, phase `{fr['failed_phase']}` exit `{fr['exit_code']}` ({fr['wall_s']} s, `oom_kill={fr['oom_kill']}`), "
            f"error: `{err_one_line}`. {fr['other_recipes_completed_on_same_repo']} other recipes completed on the exact same commit."
        )
    lines.append(
        f"- **Control failures**: `T06` (`cdxgen_default`) hit OOM (`4096 MB`) on `mage-ai__mage-ai`; "
        f"`T11` (`pip-audit_default`) failed 89/89 due to offline execution (`--network none`)."
    )
    lines.append("")

    # --- Item 3 ---
    i3 = facts["item3_dual_definition_and_rq2_sensitivity"]
    rq1 = i3["rq1_dual_definition"]
    lines.append("## 3. Dual-Definition Sensitivity (RQ1) & Human-Check Sensitivity (RQ2)")
    lines.append("")
    lines.append("### 3a. RQ1 Eligible Site Breakdown (n = 883) & Dual-Definition Undetermined Share")
    lines.append("")
    for k, v in rq1["breakdown"].items():
        lines.append(f"- `{k}`: **{v['count']}** ({100 * v['share']:.2f}%)")
    la = rq1["legacy_alias_detail"]
    ext = rq1["external_input_detail"]
    dd = rq1["dual_definition_undetermined_shares"]
    lines.append(
        f"- **Legacy aliases (155)**: `{la['pure_literal_or_constant']}/155` ({100 * la['pure_literal_or_constant_share']:.1f}%) "
        f"are pure source literals/constants (`literal`: 121, `constant`: 26, `constant+literal`: 2); the remaining "
        f"`{la['routed_via_config_or_cli_bounded_set']}` are finite source-fixed alias sets routed via repo lookup/config/bounded CLI. "
        f"Types: `{la['by_type']}`."
    )
    lines.append(
        f"- **External input (527)**: `{ext['with_literal_or_constant_route_static_default']}/527` "
        f"({100 * ext['with_literal_or_constant_route_share_of_527']:.1f}%) carry a `literal` or `constant` route alongside "
        f"the external channel (replaceable static default/fallback in source); `{ext['with_any_annotator_recorded_identity_in_original_A_or_B']}/527` "
        f"had an identity noted by at least one annotator prior to adjudication."
    )
    lines.append(
        f"- **Dual-definition sensitivity**: Strict canonical = **{100 * dd['strict_canonical_primary']['undetermined_share']:.2f}%** "
        f"(710/883); treating all 155 legacy aliases as determined = **{100 * dd['relaxed_all_155_legacy_aliases_as_determined']['undetermined_share']:.2f}%** "
        f"(555/883, {dd['relaxed_all_155_legacy_aliases_as_determined']['delta_pp']:+.2f} pp); "
        f"treating only the 149 pure literal/constant legacy aliases as determined = **{100 * dd['relaxed_149_pure_literal_constant_legacy_aliases_as_determined']['undetermined_share']:.2f}%** (561/883); "
        f"even treating both all 155 legacy aliases AND all 72 static-default external sites as determined leaves "
        f"**{100 * dd['hypothetical_legacy_aliases_plus_72_static_default_routes_as_determined']['undetermined_share']:.2f}%** (483/883) undetermined."
    )
    lines.append("")
    lines.append("### 3b. RQ2 Sensitivity to Human-Check Reference Errors")
    lines.append("")
    rq2 = i3["rq2_human_check_sensitivity"]
    hce = rq2["human_check_extrapolation"]
    lines.append(
        f"- **Human-check sample corrections**: 6 undetermined sites moved to determined (5 `DISPUTED`, 1 `UND`; all 6 are models, 0 datasets), "
        f"yielding **5 new unique `(repo, model)` relations** across 3 repos (`Xmaster6y/tdhook` +1, `LiewFeng/TeaCache` +3, `CzzzzH/FreeArt3D` +1 creating a 30th model-bearing repo). "
        f"4 of the 5 new relations (`mwhanna/gemma-scope-transcoders`, `OpenSora-VAE-v1.2`, `CogVideoX-2b`, `Latte-1`) were missed by **all 9** AIBOM configurations; "
        f"1 (`JeffreyXiang/TRELLIS-image-large` in `FreeArt3D`) was found by 7 configurations."
    )
    lines.append(
        f"- **Population extrapolation (`sensitivity.py`)**: +{hce['extra_determined_sites_estimated']} determined sites "
        f"({hce['reference_determined_sites']} -> {hce['corrected_determined_sites']}; undetermined share "
        f"{100 * hce['reference_undetermined_share']:.2f}% -> {100 * hce['corrected_undetermined_share']:.2f}%). "
        f"Tool ranking unchanged under sample-verified correction: **{rq2['sample_verified_ranking_unchanged']}**; "
        f"unchanged under uniform worst/best-case extrapolation: **{rq2['population_extrapolated_model_ranking_unchanged_uniform']}**."
    )
    lines.append("")
    lines.append(
        "| Configuration | Base Model Macro (29 repos) | Sample-Corr. Macro (30 repos) | Δ Macro | Base Micro (63 rels) | Extrap. Micro (+37 miss / hit) | Extrap. Macro (+6 repos miss / hit) | Confirmed Outside Ref (at Undet. Site) |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for t, sc in rq2["sample_verified_model_recall"].items():
        eb = rq2["population_extrapolated_model_bounds"][t]
        eo = rq2["empirical_confirmed_outside_ref_by_tool"][sc["label"]]
        lines.append(
            f"| {sc['label']} | {sc['baseline_macro']:.3f} | {sc['sample_corrected_macro']:.3f} | {sc['delta_macro']:+.3f} "
            f"| {sc['baseline_micro']:.3f} | {eb['micro_plus37_all_missed']:.3f} / {eb['micro_plus37_all_found']:.3f} "
            f"| {eb['macro_plus6repos_all_missed']:.3f} / {eb['macro_plus6repos_all_found']:.3f} "
            f"| {eo['all_confirmed_outside_ref']} ({eo['at_eligible_undetermined_site']}) |"
        )
    lines.append("")

    # --- Item 4 ---
    i4 = facts["item4_rq3_audit_breakdown"]
    lines.append("## 4. RQ3 Output Audit: Out-of-Scope AI Component vs. True Noise & Model/Dataset Split")
    lines.append("")
    t14 = i4["totals_by_group"]["paper_14"]
    t13 = i4["totals_by_group"]["paper_13_excl_t01"]
    lines.append(
        f"- **14 paper configurations total (`12,337` records)**: Confirmed = `{t14['confirmed']}`, Unsubstantiated = `{t14['unsubstantiated']}`, "
        f"Legacy alias = `{t14['legacy_alias']}`, Invalid = `{t14['invalid']}` "
        f"(**Out-of-scope AI component = `{t14['invalid_out_of_scope_ai']}` [{100 * t14['invalid_out_of_scope_ai'] / t14['invalid']:.1f}% of invalid]**, "
        f"**True noise = `{t14['invalid_true_noise']}` [{100 * t14['invalid_true_noise'] / t14['invalid']:.1f}% of invalid]**)."
    )
    lines.append(
        f"- **13 paper configurations excluding `aibomgen-cli` (`3,865` records)**: Invalid = `{t13['invalid']}` "
        f"(**Out-of-scope AI component = `{t13['invalid_out_of_scope_ai']}` [{100 * t13['invalid_out_of_scope_ai'] / t13['invalid']:.1f}% of invalid]**, "
        f"**True noise = `{t13['invalid_true_noise']}` [{100 * t13['invalid_true_noise'] / t13['invalid']:.1f}% of invalid]**)."
    )
    lines.append("")
    lines.append(
        "| Tool | Configuration | Total | Conf. | Unsub. | Alias | Invalid | Out-of-Scope AI (% inv) | True Noise (% inv) | Model (Tot/Conf/Inv) | Dataset (Tot/Conf/Inv) |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for t, d in i4["per_tool"].items():
        bm = d["by_type"]["model"]
        bd = d["by_type"]["dataset"]
        lines.append(
            f"| {t} | {d['label']} | {d['total']:,} | {d['confirmed']} | {d['unsubstantiated']} | {d['legacy_alias']} "
            f"| {d['invalid']:,} | {d['invalid_out_of_scope_ai']:,} ({d['invalid_out_of_scope_ai_pct_of_invalid']:.1f}%) "
            f"| {d['invalid_true_noise']:,} ({d['invalid_true_noise_pct_of_invalid']:.1f}%) "
            f"| {bm['total']:,}/{bm['confirmed']}/{bm['invalid']:,} | {bd['total']:,}/{bd['confirmed']}/{bd['invalid']:,} |"
        )
    lines.append("")

    # --- Item 5 ---
    i5 = facts["item5_generator_funnel"]
    lines.append("## 5. Generator Selection Funnel & Ecosystem Metadata (EXP-2026-002)")
    lines.append("")
    fs = i5["funnel_summary"]
    lines.append(
        f"- **Census date**: `{i5['census_date_utc']}` (rev 2: `{i5['census_revision2_utc']}`); "
        f"`{fs['total_census_entries']}` census entries across `{fs['unique_tool_urls']}` unique repositories -> "
        f"**{fs['study_included_aibom_tools']} AIBOM tools ({fs['study_included_aibom_configurations']} configurations)** + "
        f"**{fs['study_included_controls']} controls** + 1 supplementary (`akumar0205/AIBOM`) + 1 diagnostic (`Cisco aibom`)."
    )
    lines.append("")
    lines.append("| Tool | Stars (Census) | Licence | Pin | Role | C1/C2/C3/C4 |")
    lines.append("|---|---:|---|---|---|---|")
    for e in i5["entries"]:
        st = f"{e['stars_at_census']:,}" if isinstance(e["stars_at_census"], int) else "—"
        c_str = f"{e['c1_open_source'][:12]} / {e['c2_installable'][:12]} / {e['c3_local_source_tree'][:12]} / {e['c4_distinguishable_ai_bom'][:12]}"
        lines.append(f"| {e['tool']} | {st} | {e['licence_spdx'] or '—'} | {e['pin'] or '—'} | {e['role']} | {c_str} |")
    lines.append("")

    # --- Item 6 ---
    i6 = facts["item6_execution_pilot_provenance"]
    lines.append("## 6. 120-Repository Execution Pilot Provenance (EXP-2026-004)")
    lines.append("")
    ep = i6["estimation_prefix"]
    sf = ep["screening_funnel"]
    ef = ep["execution_funnel"]
    lines.append(
        f"- **Pool**: `{i6['nomination_pool']['pool_size']:,}` repositories across {i6['nomination_pool']['stratification']}."
    )
    lines.append(
        f"- **Estimation prefix**: `{ep['size']}` repositories ({ep['allocation']})."
    )
    lines.append(
        f"- **Screening funnel**: S1 retrievable = `{sf['S1_retrievable']['count']}` ({sf['S1_retrievable']['weighted_share']}); "
        f"S2 complete runnable command = `{sf['S2_qualifying_complete_command']['count']}` ({sf['S2_qualifying_complete_command']['weighted_share']}, 69 static losses); "
        f"S3 no documented blocker = `{sf['S3_no_documented_blocker']['count']}` ({sf['S3_no_documented_blocker']['weighted_share']}, 21 static losses); "
        f"+ 1 Python-3.6 interpreter-scope loss."
    )
    lines.append(
        f"- **Execution funnel (CETUS CPU-only sandbox)**: L0 E1/E2 = `{ef['L0_E1_env_built']['count']}` ({ef['L0_E1_env_built']['weighted_share']}), "
        f"L0 E3 Hub-resolved load = **`{ef['L0_E3_hub_resolved_load']['count']}`** (`{ef['L0_E3_hub_resolved_load']['weighted_share']}`, CI `{ef['L0_E3_hub_resolved_load']['ci95_envelope']}`); "
        f"L1 E1/E2 = `{ef['L1_E1_env_built']['count']}`, L1 E3 = `{ef['L1_E3_hub_resolved_load']['count']}`."
    )
    lines.append(
        f"- **Closed execution dispositions**: {ef['closed_execution_outcomes']}. Causes: {ef['execution_loss_causes']}"
    )
    lines.append(
        f"- **External curated benchmarks (Source B)**: SUPER = {ep['source_b_external_benchmarks']['SUPER']}; "
        f"ML-Bench = {ep['source_b_external_benchmarks']['ML_Bench']}."
    )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    repos89 = sorted((A / "repos89.txt").read_text().strip().split(","))
    assert len(repos89) == 89
    sites = json.loads((A / "bundle/sites.json").read_text())
    outputs = json.loads((A / "bundle/outputs.json").read_text())
    runs = json.loads((A / "bundle/runs.json").read_text())
    tool_codes = json.loads((EXP005 / "pipeline/tool_codes.json").read_text())

    facts = {
        "generator_script": "paper/tosem/scripts/compute_revision_stats.py",
        "item1_subjects_and_attrition": compute_item1_subjects_and_attrition(repos89, sites),
        "item2_provenance": compute_item2_provenance(),
        "item3_dual_definition_and_rq2_sensitivity": compute_item3_sensitivity(sites, outputs, runs, tool_codes),
        "item4_rq3_audit_breakdown": compute_item4_rq3_audit(sites, outputs, tool_codes),
        "item5_generator_funnel": compute_item5_generator_funnel(),
        "item6_execution_pilot_provenance": compute_item6_pilot_provenance(),
    }

    OUT_JSON.write_text(json.dumps(facts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    OUT_MD.write_text(render_markdown(facts), encoding="utf-8")
    print(f"Wrote {OUT_JSON} ({OUT_JSON.stat().st_size:,} bytes)")
    print(f"Wrote {OUT_MD} ({OUT_MD.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
