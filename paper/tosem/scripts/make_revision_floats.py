"""Generate all TOSEM revision figures and LaTeX table fragments from frozen JSON artifacts.

Usage (from anywhere):
    uv run --offline --with matplotlib python paper/tosem/scripts/make_revision_floats.py

Reads (read-only):
    - architecture-review/tosem_revision_facts.json
    - architecture-review/ast_baseline_results.json
    - architecture-review/failure-analysis.json
    - data/v2/exp005_study_analysis/analysis/{intervals,bounds,inventory_*}.json
    - data/v2/exp005_study_analysis/analysis_supp/intervals.json
    - experiments/EXP-2026-005/pipeline/tool_codes.json

Writes:
    - paper/tosem/figures/rq1_determination.pdf
    - paper/tosem/figures/recall.pdf
    - paper/tosem/figures/rq3_audit.pdf
    - paper/tosem/tables/subjects.tex
    - paper/tosem/tables/generators.tex
    - paper/tosem/tables/recall.tex
    - paper/tosem/tables/misses.tex
    - paper/tosem/tables/audit_causes.tex
    - paper/tosem/tables/audit_by_type.tex
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np

ROOT = Path(__file__).resolve().parents[3]
PAPER = ROOT / "paper" / "tosem"
A = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "data/v2/exp005_study_analysis"
ARCH = ROOT / "architecture-review"
TOOL_CODES = ROOT / "experiments/EXP-2026-005/pipeline/tool_codes.json"

# Canonical configuration order matching Table tab:generators.
AIBOM = [
    ("aibomgen-cli_default.json", r"\texttt{aibomgen-cli}, default", "aibomgen-cli"),
    ("airom_pinned-rules.json", r"\texttt{airom}, pinned rules", "airom"),
    ("cdxgen_aibom.json", r"\texttt{cdxgen}, AIBOM mode", "cdxgen AIBOM"),
    ("cdxgen_t-ai.json", r"\texttt{cdxgen}, T-AI mode", "cdxgen T-AI"),
    ("deltacodec-aibom-cli_default.json", r"\texttt{deltacodec-aibom-cli}, default", "deltacodec"),
    ("hts-aibom_default.json", r"\texttt{hts-aibom}, default", "hts-aibom"),
    ("operational-aibom_default.json", r"\texttt{operational-aibom}, default", "operational-aibom"),
    ("trusera-ai-bom_default.json", r"\texttt{trusera-ai-bom}, default", "trusera"),
    ("trusera-ai-bom_deep.json", r"\texttt{trusera-ai-bom}, \texttt{--deep}", "trusera deep"),
]
CONTROLS = [
    ("aisbom_default.json", r"\texttt{aisbom}", None),
    ("cdxgen_default.json", r"\texttt{cdxgen}, default SBOM", None),
    ("pip-audit_default.json", r"\texttt{pip-audit}", None),
    ("syft_default.json", r"\texttt{syft}", None),
    ("trivy_default.json", r"\texttt{trivy}", None),
]
EXCLUDED = {"akumar-aibom_source-run.json"}

# Paper palette (anchored on existing #3B6EA8 blue and #C8783C orange)
C_BLUE = "#3B6EA8"
C_ORANGE = "#C8783C"
C_TEAL = "#5B9A8B"
C_DARK_TEAL = "#2A6F68"
C_GREY = "#B8C0CC"
C_CRIMSON = "#B0413E"
C_DARK = "#2B2B2B"

plt.rcParams.update(
    {
        "font.size": 8,
        "axes.labelsize": 8,
        "axes.titlesize": 8.5,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "legend.fontsize": 7.2,
        "pdf.fonttype": 42,
        "font.family": "sans-serif",
        "font.sans-serif": ["Arial", "DejaVu Sans"],
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.linewidth": 0.6,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "xtick.major.size": 2.5,
        "ytick.major.size": 2.5,
    }
)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def f2(x: float) -> str:
    return str(Decimal(repr(float(x))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def f3(x: float) -> str:
    return str(Decimal(repr(float(x))).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP))


def fpct1(x: float) -> str:
    return str(Decimal(repr(float(x) * 100.0)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def ci(interval: list[float]) -> str:
    return f"[{f2(interval[0])}, {f2(interval[1])}]"


def num(n: int) -> str:
    return f"{int(n):,}".replace(",", "{,}")


def fmt_stat(x: float) -> str:
    """Format median/IQR cleanly: integer if exact whole number, else 1 decimal."""
    r = round(float(x), 1)
    if abs(r - round(r)) < 1e-9:
        return num(int(round(r)))
    whole, frac = f"{r:,.1f}".split(".")
    return whole.replace(",", "{,}") + "." + frac


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(f"wrote {path.relative_to(ROOT)}")


def main() -> None:
    facts = load_json(ARCH / "tosem_revision_facts.json")
    ast_res = load_json(ARCH / "ast_baseline_results.json")
    fail_an = load_json(ARCH / "failure-analysis.json")
    codes = load_json(TOOL_CODES)
    assert set(codes) == {r for r, _, _ in AIBOM + CONTROLS} | EXCLUDED

    aibom_tools = [(codes[r], lab, short) for r, lab, short in AIBOM]
    control_tools = [(codes[r], lab, short) for r, lab, short in CONTROLS]
    all_tools = aibom_tools + control_tools

    intervals = load_json(A / "analysis/intervals.json")["result"]["domains"]
    intervals_supp = load_json(A / "analysis_supp/intervals.json")["result"]["domains"]
    bounds = load_json(A / "analysis/bounds.json")["result"]
    inv = {t: load_json(A / f"analysis/inventory_{t}.json")["result"] for t, _, _ in all_tools}

    # ------------------------------------------------------------------
    # Compute AST baseline Model vs Dataset audit counts programmatically
    # ------------------------------------------------------------------
    ast_audit = ast_res["output_audit_strict"]
    ast_t5 = ast_res["table5_breakdown"]["strict"]
    non_ref_counts = Counter((r["type"], r["audit_decision"]) for r in ast_res["non_reference_strict_records"])
    ast_by_type = {}
    for ty, key in (("model", "Model"), ("dataset", "Dataset")):
        in_ref = ast_t5["relation_type"][key]["found_by_baseline"]
        conf = in_ref + non_ref_counts[(ty, "confirmed")]
        unsub = non_ref_counts[(ty, "unsubstantiated")]
        inval = non_ref_counts[(ty, "invalid")]
        tot = conf + unsub + inval
        ast_by_type[ty] = {"total": tot, "confirmed": conf, "unsubstantiated": unsub, "invalid": inval}
    assert ast_by_type["model"]["total"] + ast_by_type["dataset"]["total"] == ast_audit["emitted"]
    assert ast_by_type["model"]["confirmed"] + ast_by_type["dataset"]["confirmed"] == ast_audit["confirmed"]
    assert ast_by_type["model"]["invalid"] + ast_by_type["dataset"]["invalid"] == ast_audit["invalid"]
    assert ast_by_type["model"]["unsubstantiated"] + ast_by_type["dataset"]["unsubstantiated"] == ast_audit["unsubstantiated"]

    # ==================================================================
    # TABLE 1: tables/subjects.tex
    # ==================================================================
    item1 = facts["item1_subjects_and_attrition"]
    attr = item1["attrition_89_vs_8"]
    arch_data = item1["archetypes_89"]
    rq1_bd = facts["item3_dual_definition_and_rq2_sensitivity"]["rq1_dual_definition"]

    attr_metrics = [
        ("stars", "GitHub stars"),
        ("seart_code_lines", "SEART total LOC"),
        ("seart_py_code_lines", "SEART Python LOC"),
        ("tracked_files", "Tracked files"),
    ]
    arch_order = [
        ("research_paper_code", "Research / Training"),
        ("library_framework", "Library / Framework"),
        ("benchmark_dataset_tutorial", "Benchmark / Tutorial"),
        ("app_ui_plugin", "End-User App / Plugin"),
    ]

    subj_lines = [
        r"\begin{tabular}{@{}l@{\hspace{6pt}}r@{\hspace{4pt}}r@{\hspace{8pt}}r@{\hspace{4pt}}r@{\hspace{8pt}}r@{\hspace{6pt}}r@{}}",
        r"\toprule",
        r"\multicolumn{7}{@{}l}{\emph{Panel A: Attrition comparison (89 analysed vs.\ 8 missing screen-positive repositories)}} \\",
        r"\midrule",
        r" & \multicolumn{2}{c}{Analysed ($n=89$)} & \multicolumn{2}{c}{Missing ($n=8$)} & \multicolumn{2}{c}{Difference} \\",
        r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(l){6-7}",
        r"Metric & Median & (IQR) & Median & (IQR) & MW-U $p$ & Cliff's $\delta$ \\",
        r"\midrule",
    ]
    for key, label in attr_metrics:
        m = attr[key]
        a89 = m["analysed_89"]
        m8 = m["missing_8"]
        mw = m["mann_whitney_u"]
        delta = mw["cliffs_delta_missing_minus_analysed"]
        delta_s = f"$+{f2(delta)}$" if delta >= 0 else f"$-{f2(abs(delta))}$"
        subj_lines.append(
            f"{label} & {fmt_stat(a89['median'])} & ({fmt_stat(a89['iqr'])}) & "
            f"{fmt_stat(m8['median'])} & ({fmt_stat(m8['iqr'])}) & "
            f"{f3(mw['p_value_two_sided'])} & {delta_s} \\\\"
        )

    subj_lines += [
        r"\midrule",
        r"\multicolumn{7}{@{}l}{\emph{Panel B: Project archetype stratification of the 89 analysed repositories}} \\",
        r"\midrule",
        r"Project archetype & Repos & Elig.\ repos & Elig.\ sites & Undet.\ \% & Ext.\ in.\ \% & Alias \% \\",
        r"\midrule",
    ]
    tot_repos = tot_elig_repos = tot_sites = tot_undet = tot_ext = tot_alias = 0
    for key, label in arch_order:
        a = arch_data[key]
        tot_repos += a["n_repos"]
        tot_elig_repos += a["n_eligible_repos"]
        tot_sites += a["eligible_sites"]
        tot_undet += a["undetermined_sites"]
        tot_ext += a["external_input_sites"]
        tot_alias += a["legacy_alias_sites"]
        subj_lines.append(
            f"{label} & {num(a['n_repos'])} & {num(a['n_eligible_repos'])} & {num(a['eligible_sites'])} & "
            f"{fpct1(a['pooled_undetermined_share'])}\\% & {fpct1(a['pooled_external_input_share'])}\\% & "
            f"{fpct1(a['pooled_legacy_alias_share'])}\\% \\\\"
        )
    assert tot_repos == 89 and tot_elig_repos == 75 and tot_sites == rq1_bd["eligible_total"] == 883
    assert tot_undet == rq1_bd["dual_definition_undetermined_shares"]["strict_canonical_primary"]["undetermined"] == 710
    assert tot_ext == rq1_bd["breakdown"]["external_input"]["count"] == 527
    assert tot_alias == rq1_bd["breakdown"]["legacy_alias"]["count"] == 155

    subj_lines += [
        r"\midrule",
        f"All analysed & {num(tot_repos)} & {num(tot_elig_repos)} & {num(tot_sites)} & "
        f"{fpct1(tot_undet / tot_sites)}\\% & {fpct1(tot_ext / tot_sites)}\\% & {fpct1(tot_alias / tot_sites)}\\% \\\\",
        r"\bottomrule",
        r"\end{tabular}",
        "",
    ]
    write_text(PAPER / "tables/subjects.tex", "\n".join(subj_lines))

    # ==================================================================
    # TABLE 2: tables/generators.tex
    # ==================================================================
    funnel_entries = facts["item5_generator_funnel"]["entries"]
    stars_by_url: dict[str, int] = {}
    entry_by_url: dict[str, dict] = {}
    for e in funnel_entries:
        url = e["repo_url"]
        if e["stars_at_census"] is not None:
            stars_by_url[url] = int(e["stars_at_census"])
        if url not in entry_by_url or e["stars_at_census"] is not None:
            entry_by_url[url] = e

    def gen_meta(url: str, fallback_pin: str) -> tuple[str, str, str]:
        e = entry_by_url[url]
        stars = num(stars_by_url[url]) if url in stars_by_url else "---"
        lic = e["licence_spdx"]
        return fallback_pin, stars, lic

    gen_aibom_rows = [
        (r"\texttt{aibomgen-cli}, default", "https://github.com/idlab-discover/aibomgen-cli", "v0.2.1", "Regex (code, config, Markdown)"),
        (r"\texttt{airom}, pinned rules", "https://github.com/airomhq/airom", "v0.4.7", "Lexer + regex; auto-upd.\\ off"),
        (r"\texttt{cdxgen}, AIBOM mode", "https://github.com/cdxgen/cdxgen", "v13.2.0", r"Regex + pkg table (\texttt{aibom})"),
        (r"\texttt{cdxgen}, T-AI mode", "https://github.com/cdxgen/cdxgen", "v13.2.0", r"Regex + pkg table (\texttt{-t ai})"),
        (r"\texttt{deltacodec-aibom-cli}", "https://github.com/DeltaCodec/AIBOM-CLI", "v0.1.0 (src)", "Regex (.py/.ipynb) + weights"),
        (r"\texttt{hts-aibom}, default", "https://github.com/Hts-Public-Fork/aibom", "v0.2.0 (src)", "Keyword rules + manifests"),
        (r"\texttt{operational-aibom}", "https://github.com/Jason-Doyle/operational-aibom", "v1.0.0", "Hosted-model regex + files"),
        (r"\texttt{trusera-ai-bom}, default", "https://github.com/Trusera/ai-bom", "v3.6.0", "Line regex + dep.\\ files"),
        (r"\texttt{trusera-ai-bom}, \texttt{--deep}", "https://github.com/Trusera/ai-bom", "v3.6.0", "Default + Python AST scan"),
    ]
    gen_ctrl_rows = [
        (r"\texttt{aisbom}", "https://github.com/Lab700xOrg/aisbom", "v1.6.0", "Model weight files + deps"),
        (r"\texttt{cdxgen}, default SBOM", "https://github.com/cdxgen/cdxgen", "v13.2.0", "Package SBOM (no AI mode)"),
        (r"\texttt{pip-audit}", "https://github.com/pypa/pip-audit", "v2.10.1", "PyPI vuln.\\ scan (needs net)"),
        (r"\texttt{syft}", "https://github.com/anchore/syft", "v1.54.0", "Package SBOM + GGUF/safetensors"),
        (r"\texttt{trivy}", "https://github.com/aquasecurity/trivy", "v0.75.0", "Package SBOM scanner"),
    ]

    gen_lines = [
        r"\begin{tabular}{@{}l@{\hspace{5pt}}l@{\hspace{5pt}}l@{\hspace{5pt}}r@{\hspace{5pt}}l@{\hspace{5pt}}l@{}}",
        r"\toprule",
        r"Role & Configuration & Pin & Stars & License & Scope / method \\",
        r"\midrule",
    ]
    for i, (cfg, url, pin, scope) in enumerate(gen_aibom_rows):
        p, st, lic = gen_meta(url, pin)
        role = r"\multirow{9}{*}{AIBOM}" if i == 0 else ""
        gen_lines.append(f"{role} & {cfg} & {p} & {st} & {lic} & {scope} \\\\")
    gen_lines.append(r"\midrule")
    for i, (cfg, url, pin, scope) in enumerate(gen_ctrl_rows):
        p, st, lic = gen_meta(url, pin)
        role = r"\multirow{5}{*}{Control}" if i == 0 else ""
        gen_lines.append(f"{role} & {cfg} & {p} & {st} & {lic} & {scope} \\\\")
    gen_lines += [r"\bottomrule", r"\end{tabular}", ""]
    write_text(PAPER / "tables/generators.tex", "\n".join(gen_lines))

    # ==================================================================
    # TABLE 3: tables/recall.tex  &  FIGURE 2 data
    # ==================================================================
    c2b = bounds["C2"]
    M_RETRIEVAL, M_ANNOTATION = 25, 8
    assert abs(bounds["retrieval_nonresponse_rate"] - M_RETRIEVAL / 867) < 1e-12
    M_MISSING = M_RETRIEVAL + M_ANNOTATION

    def nonresponse(rec: dict, m: int) -> tuple[float, float]:
        n = rec["contributors"]
        lo, hi = rec["run_failure"]
        return lo * n / (n + m), (hi * n + m) / (n + m)

    rec_rows = []
    fig_recall = {"model": [], "dataset": []}
    den = {}
    t01_code = codes["aibomgen-cli_default.json"]
    c1 = {ty: inv[t01_code][ty]["c1"] for ty in ("model", "dataset")}

    for t, label, short in all_tools:
        rs = inv[t]["run_status_counts"]
        assert sum(rs.values()) == 89, (t, rs)
        cells = [label, str(rs["complete"])]
        for ty in ("model", "dataset"):
            dom = intervals[f"c2/{t}/{ty}"]
            s1 = inv[t][ty]["c2"]["s1"]
            assert abs(dom["estimate"] - s1["estimate"]) < 1e-9, (t, ty)
            den.setdefault(ty, (dom["denominator"], c1[ty]["relations"]))
            assert dom["denominator"] == den[ty][0]
            blo, bhi = nonresponse(c2b[ty][t], M_MISSING)
            cells += [f2(dom["estimate"]), ci(dom["interval"]), ci([blo, bhi])]
            if short:
                fig_recall[ty].append((short, dom["estimate"], dom["interval"]))
        rec_rows.append(cells)

    ast_strict = ast_res["recall"]["strict"]
    ast_row = [
        r"AST baseline (deterministic)",
        str(ast_res["repositories"]),
        f2(ast_strict["model"]["estimate"]),
        ci(ast_strict["model"]["ci_95"]),
        ci(ast_strict["model"]["bounds"]),
        f2(ast_strict["dataset"]["estimate"]),
        ci(ast_strict["dataset"]["ci_95"]),
        ci(ast_strict["dataset"]["bounds"]),
    ]

    (rm, relm), (rd, reld) = den["model"], den["dataset"]
    rec_tex = [
        r"\begin{tabular}{@{}l@{\hspace{6pt}}r@{\hspace{6pt}}l@{\hspace{5pt}}l@{\hspace{5pt}}l@{\hspace{7pt}}l@{\hspace{5pt}}l@{\hspace{5pt}}l@{}}",
        r"\toprule",
        r" & & \multicolumn{3}{c}{Model} & \multicolumn{3}{c}{Dataset} \\",
        rf" & & \multicolumn{{3}}{{c}}{{({rm} repos., {relm} relations)}} & \multicolumn{{3}}{{c}}{{({rd} repos., {reld} relations)}} \\",
        r"\cmidrule(lr){3-5}\cmidrule(l){6-8}",
        r"Configuration & Runs & Rec. & 95\% int. & Bounds & Rec. & 95\% int. & Bounds \\",
        r"\midrule",
    ]
    rec_tex += [" & ".join(r) + r" \\" for r in rec_rows[: len(aibom_tools)]]
    rec_tex += [r"\midrule"] + [" & ".join(r) + r" \\" for r in rec_rows[len(aibom_tools) :]]
    rec_tex += [r"\midrule", " & ".join(ast_row) + r" \\", r"\bottomrule", r"\end{tabular}", ""]
    write_text(PAPER / "tables/recall.tex", "\n".join(rec_tex))

    # ==================================================================
    # TABLE 4: tables/misses.tex
    # ==================================================================
    misses_tbl = fail_an["tables"]["misses"]
    miss_tool_keys = [
        "aibomgen-cli, default",
        "airom, pinned rules",
        "cdxgen, AIBOM mode",
        "cdxgen, T-AI mode",
        "deltacodec-aibom-cli, default",
        "trusera-ai-bom, default",
    ]

    def miss_row(label: str, d: dict, ast_val: int, indent: bool = True) -> str:
        assert d["trusera-ai-bom, default"] == d["trusera-ai-bom, --deep"]
        assert d["hts-aibom, default"] == 0 and d["operational-aibom, default"] == 0
        prefix = r"\quad " if indent else ""
        vals = [d["relations"], d["any"]] + [d[k] for k in miss_tool_keys] + [ast_val]
        return prefix + label + " & " + " & ".join(str(v) for v in vals) + r" \\"

    miss_tex = [
        r"\begin{tabular}{@{}l@{\hspace{4pt}}r@{\hspace{4pt}}r@{\hspace{4.5pt}}r@{\hspace{4pt}}r@{\hspace{4pt}}r@{\hspace{4pt}}r@{\hspace{4pt}}r@{\hspace{4pt}}r@{\hspace{7pt}}r@{}}",
        r"\toprule",
        r" & & & \multicolumn{6}{c}{Evaluated AIBOM configurations} & \multicolumn{1}{c@{}}{Ref.} \\",
        r"\cmidrule(lr){4-9}\cmidrule(l){10-10}",
        r" & & \multicolumn{1}{@{\hspace{4pt}}c}{Found} & \multicolumn{1}{@{\hspace{4.5pt}}c}{\texttt{aibom-}} & \multicolumn{1}{@{\hspace{4pt}}c}{} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{cdxgen}} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{cdxgen}} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{delta-}} & \multicolumn{1}{@{\hspace{4pt}}c}{} & \multicolumn{1}{@{\hspace{7pt}}c@{}}{AST} \\",
        r"Relations grouped by & \multicolumn{1}{@{\hspace{4pt}}c}{Rels.} & \multicolumn{1}{@{\hspace{4pt}}c}{by any} & \multicolumn{1}{@{\hspace{4.5pt}}c}{\texttt{gen}} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{airom}} & \multicolumn{1}{@{\hspace{4pt}}c}{AIBOM} & \multicolumn{1}{@{\hspace{4pt}}c}{T-AI} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{codec}} & \multicolumn{1}{@{\hspace{4pt}}c}{\texttt{trusera}} & \multicolumn{1}{@{\hspace{7pt}}c@{}}{base.} \\",
        r"\midrule",
        r"\multicolumn{10}{@{}l}{\textit{Where the identity string is written}} \\",
    ]
    for row_label, row_d in misses_tbl["Where the identity string is written"]:
        ast_v = ast_t5["where_written"][row_label]["found_by_baseline"]
        assert ast_t5["where_written"][row_label]["relations"] == row_d["relations"]
        assert ast_t5["where_written"][row_label]["found_by_any_9"] == row_d["any"]
        miss_tex.append(miss_row(row_label, row_d, ast_v))
    miss_tex += [r"\midrule", r"\multicolumn{10}{@{}l}{\textit{Loading function}} \\"]
    for row_label, row_d in misses_tbl["Loading function"]:
        raw_key = row_label.replace(r"\texttt{", "").replace("}", "").replace(r"\_", "_")
        ast_v = ast_t5["loading_function"][raw_key]["found_by_baseline"]
        assert ast_t5["loading_function"][raw_key]["relations"] == row_d["relations"]
        miss_tex.append(miss_row(row_label, row_d, ast_v))
    miss_tex += [r"\midrule", r"\multicolumn{10}{@{}l}{\textit{Relation type}} \\"]
    for row_label, row_d in misses_tbl["Relation type"]:
        ast_v = ast_t5["relation_type"][row_label]["found_by_baseline"]
        assert ast_t5["relation_type"][row_label]["relations"] == row_d["relations"]
        miss_tex.append(miss_row(row_label, row_d, ast_v))
    miss_tex += [
        r"\midrule",
        miss_row("All relations", misses_tbl["All relations"], ast_t5["all_relations"]["found_by_baseline"], indent=False),
        r"\bottomrule",
        r"\end{tabular}",
        "",
    ]
    write_text(PAPER / "tables/misses.tex", "\n".join(miss_tex))

    # ==================================================================
    # TABLE 5: tables/audit_causes.tex
    # ==================================================================
    per_tool_rq3 = facts["item4_rq3_audit_breakdown"]["per_tool"]
    cause_tbl = fail_an["tables"]["audit_causes"]

    ac_tex = [
        r"\begin{tabular}{@{}l@{\hspace{5pt}}r@{\hspace{5pt}}r@{\hspace{5pt}}r@{\hspace{7pt}}r@{\hspace{5pt}}r@{\hspace{5pt}}r@{\hspace{7pt}}r@{\hspace{5pt}}r@{\hspace{5pt}}r@{}}",
        r"\toprule",
        r" & & & & \multicolumn{3}{c}{Invalid} & \multicolumn{3}{c@{}}{Unsubstantiated} \\",
        r"\cmidrule(lr){5-7}\cmidrule(l){8-10}",
        r" & & & Legacy & & Out-of- & True & & Docs & No \\",
        r"Configuration & Emitted & Conf. & alias & All & scope AI & noise & All & only & site \\",
        r"\midrule",
    ]
    for i, (t, tex_label, _) in enumerate(all_tools):
        if i == len(aibom_tools):
            ac_tex.append(r"\midrule")
        pt = per_tool_rq3[t]
        ct = cause_tbl[pt["label"]]
        emitted = pt["total"]
        conf = pt["confirmed"]
        alias = pt["legacy_alias"]
        inv_all = pt["invalid"]
        oos = pt["invalid_out_of_scope_ai"]
        noise = pt["invalid_true_noise"]
        unsub = pt["unsubstantiated"]
        c5 = ct["C5"]
        c6 = ct["C6"]
        assert emitted == conf + alias + inv_all + unsub, (t, pt)
        assert inv_all == oos + noise, (t, pt)
        assert unsub == c5 + c6, (t, ct)
        assert ct["emitted"] == emitted and ct["confirmed"] == conf and ct["invalid"] == inv_all
        row = [tex_label, num(emitted), num(conf), num(alias), num(inv_all), num(oos), num(noise), num(unsub), num(c5), num(c6)]
        ac_tex.append(" & ".join(row) + r" \\")

    # AST baseline bottom reference row
    ast_tags = ast_audit["by_decision_reason_tag"]
    ast_c5 = ast_tags.get("unsubstantiated:doc_or_comment_only", 0) + ast_tags.get("unsubstantiated:agent_instruction_only", 0)
    ast_c6 = ast_tags.get("unsubstantiated:other", 0) + ast_tags.get("unsubstantiated:dynamic_or_absent", 0)
    assert ast_c5 + ast_c6 == ast_audit["unsubstantiated"]
    ast_oos = 0  # all 4 invalid records are invalid:non_hub_string (project-local bucket names)
    ast_noise = ast_audit["invalid"] - ast_oos
    assert ast_audit["emitted"] == ast_audit["confirmed"] + ast_audit["legacy_alias"] + ast_audit["invalid"] + ast_audit["unsubstantiated"]
    ast_ac_row = [
        r"AST baseline (deterministic)",
        num(ast_audit["emitted"]),
        num(ast_audit["confirmed"]),
        num(ast_audit["legacy_alias"]),
        num(ast_audit["invalid"]),
        num(ast_oos),
        num(ast_noise),
        num(ast_audit["unsubstantiated"]),
        num(ast_c5),
        num(ast_c6),
    ]
    ac_tex += [r"\midrule", " & ".join(ast_ac_row) + r" \\", r"\bottomrule", r"\end{tabular}", ""]
    write_text(PAPER / "tables/audit_causes.tex", "\n".join(ac_tex))

    # ==================================================================
    # TABLE 6: tables/audit_by_type.tex
    # ==================================================================
    abt_tex = [
        r"\begin{tabular}{@{}l@{\hspace{8pt}}rrr@{\hspace{10pt}}rrr@{}}",
        r"\toprule",
        r" & \multicolumn{3}{c}{Model records} & \multicolumn{3}{c@{}}{Dataset records} \\",
        r"\cmidrule(lr){2-4}\cmidrule(l){5-7}",
        r"Configuration & Emitted & Conf. & Invalid & Emitted & Conf. & Invalid \\",
        r"\midrule",
    ]
    for i, (t, tex_label, _) in enumerate(all_tools):
        if i == len(aibom_tools):
            abt_tex.append(r"\midrule")
        bt = per_tool_rq3[t]["by_type"]
        m, d = bt["model"], bt["dataset"]
        assert m["total"] + d["total"] == per_tool_rq3[t]["total"]
        assert m["confirmed"] + d["confirmed"] == per_tool_rq3[t]["confirmed"]
        assert m["invalid"] + d["invalid"] == per_tool_rq3[t]["invalid"]
        row = [
            tex_label,
            num(m["total"]),
            num(m["confirmed"]),
            num(m["invalid"]),
            num(d["total"]),
            num(d["confirmed"]),
            num(d["invalid"]),
        ]
        abt_tex.append(" & ".join(row) + r" \\")
    ast_abt_row = [
        r"AST baseline (deterministic)",
        num(ast_by_type["model"]["total"]),
        num(ast_by_type["model"]["confirmed"]),
        num(ast_by_type["model"]["invalid"]),
        num(ast_by_type["dataset"]["total"]),
        num(ast_by_type["dataset"]["confirmed"]),
        num(ast_by_type["dataset"]["invalid"]),
    ]
    abt_tex += [r"\midrule", " & ".join(ast_abt_row) + r" \\", r"\bottomrule", r"\end{tabular}", ""]
    write_text(PAPER / "tables/audit_by_type.tex", "\n".join(abt_tex))

    # ==================================================================
    # FIGURE 1: figures/rq1_determination.pdf
    # ==================================================================
    fig1, (ax1, ax2) = plt.subplots(1, 2, figsize=(5.45, 2.72), gridspec_kw={"width_ratios": [1.14, 1.0]})

    # --- Panel A: Horizontal 100% stacked bar by project archetype ---
    overall_n = rq1_bd["eligible_total"]
    bd = rq1_bd["breakdown"]
    panel_a_rows = [
        (
            f"Overall\n(n={overall_n})",
            bd["determined"]["count"] / overall_n * 100,
            bd["legacy_alias"]["count"] / overall_n * 100,
            bd["external_input"]["count"] / overall_n * 100,
            (bd["codebook_ambiguity"]["count"] + bd["other"]["count"]) / overall_n * 100,
        )
    ]
    for key, short_lab in [
        ("research_paper_code", "Research /\nTraining"),
        ("library_framework", "Library /\nFramework"),
        ("benchmark_dataset_tutorial", "Benchmark /\nTutorial"),
        ("app_ui_plugin", "End-User App\n/ Plugin"),
    ]:
        a = arch_data[key]
        n_s = a["eligible_sites"]
        panel_a_rows.append(
            (
                f"{short_lab} ({n_s})",
                a["determined_sites"] / n_s * 100,
                a["legacy_alias_sites"] / n_s * 100,
                a["external_input_sites"] / n_s * 100,
                (a["codebook_ambiguity_sites"] + a["other_undetermined_sites"]) / n_s * 100,
            )
        )

    # y positions: Overall on top with a slight gap above the 4 archetypes
    y_a = np.array([4.35, 3.0, 2.0, 1.0, 0.0])
    seg_specs = [
        ("Determined", C_BLUE, "white"),
        ("Legacy alias", C_TEAL, "white"),
        ("External input", C_ORANGE, "white"),
        ("Ambig. / other", C_GREY, C_DARK),
    ]
    lefts = np.zeros(len(panel_a_rows))
    bar_h = 0.64
    for s_idx, (s_lab, s_col, txt_col) in enumerate(seg_specs):
        vals = np.array([r[s_idx + 1] for r in panel_a_rows])
        ax1.barh(y_a, vals, left=lefts, height=bar_h, color=s_col, edgecolor="white", linewidth=0.5, label=s_lab, zorder=2)
        for yi, v, lft in zip(y_a, vals, lefts):
            if v >= 10.5:
                ax1.text(
                    lft + v / 2.0,
                    yi,
                    f"{v:.0f}%",
                    ha="center",
                    va="center",
                    fontsize=6.5,
                    color=txt_col,
                    fontweight="bold" if yi == y_a[0] else "normal",
                    zorder=3,
                )
        lefts += vals

    ax1.axhline(3.68, color="#888888", linestyle="--", linewidth=0.55, zorder=1)
    ax1.set_yticks(y_a)
    ax1.set_yticklabels([r[0] for r in panel_a_rows], fontsize=6.7)
    ax1.get_yticklabels()[0].set_fontweight("bold")
    ax1.set_xlim(0, 100)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xlabel("Share of eligible sites (%)")
    ax1.set_title("(a) By project archetype", loc="left", fontsize=8.2, fontweight="bold", pad=27)
    ax1.grid(axis="x", linewidth=0.35, color="#e0e0e0", zorder=0)
    ax1.legend(
        loc="lower left",
        bbox_to_anchor=(-0.02, 1.02),
        ncol=2,
        frameon=False,
        handlelength=1.0,
        handletextpad=0.4,
        columnspacing=0.9,
        borderaxespad=0.0,
        fontsize=6.4,
    )

    # --- Panel B: Undetermined share U_c by origin channel ---
    chan_specs = [
        ("environment", "Environment", False, "sparse"),
        ("config", "Config file", True, None),
        ("external", "Other external", True, None),
        ("cli", "Command line", False, "pt. est."),
        ("literal", "String literal", True, None),
        ("constant", "Named constant", True, None),
    ]
    y_b = np.arange(len(chan_specs))[::-1]
    strict_all = intervals_supp["c3/all"]["estimate"]
    relaxed_all = rq1_bd["dual_definition_undetermined_shares"]["relaxed_all_155_legacy_aliases_as_determined"]["undetermined_share"]

    for yi, (ckey, clab, show_ci, note) in zip(y_b, chan_specs):
        dom = intervals[f"c3/{ckey}"]
        est = dom["estimate"]
        lo, hi = dom["interval"]
        is_ext = ckey in ("environment", "config", "external", "cli")
        col = C_ORANGE if is_ext else C_BLUE
        ax2.barh(yi, est, height=0.60, color=col, edgecolor="none", alpha=0.92, zorder=2)
        if show_ci:
            ax2.errorbar(
                est,
                yi,
                xerr=[[est - lo], [hi - est]],
                fmt="none",
                ecolor=C_DARK,
                elinewidth=0.75,
                capsize=1.8,
                capthick=0.75,
                zorder=3,
            )
            if is_ext:
                ax2.text(max(est, hi) + 0.03, yi, f"{f2(est)}", ha="left", va="center", fontsize=6.6, color=C_DARK, zorder=4)
            else:
                # Place value inside left of blue bar (clear of both CI whisker and vertical reference lines)
                ax2.text(0.04, yi, f"{f2(est)}", ha="left", va="center", fontsize=6.6, color="white", fontweight="bold", zorder=4)
        else:
            suffix = f" ({note})" if note else ""
            ax2.text(est + 0.03, yi, f"{f2(est)}{suffix}", ha="left", va="center", fontsize=6.4, color=C_DARK, zorder=4)

    ax2.axvline(strict_all, color="#333333", linestyle="--", linewidth=0.75, zorder=3)
    ax2.axvline(relaxed_all, color=C_DARK_TEAL, linestyle=":", linewidth=0.95, zorder=3)
    ax2.text(strict_all + 0.02, 5.72, f"Strict {f2(strict_all)}", ha="left", va="bottom", fontsize=6.3, color="#333333")
    ax2.text(relaxed_all - 0.02, 5.72, f"Alias-res. {f2(relaxed_all)}", ha="right", va="bottom", fontsize=6.3, color=C_DARK_TEAL)

    ax2.set_yticks(y_b)
    ax2.set_yticklabels([f"{clab} ({intervals[f'c3/{ckey}']['denominator']})" for ckey, clab, _, _ in chan_specs], fontsize=6.7)
    ax2.set_xlim(0, 1.50)
    ax2.set_ylim(-0.55, 5.65)
    ax2.set_xticks([0.0, 0.25, 0.5, 0.75, 1.0])
    ax2.set_xticklabels(["0.0", "0.25", "0.50", "0.75", "1.0"])
    ax2.set_xlabel(r"Undetermined share ($U_c$)")
    ax2.set_title("(b) By origin channel", loc="left", fontsize=8.2, fontweight="bold", pad=27)
    ax2.grid(axis="x", linewidth=0.35, color="#e0e0e0", zorder=0)

    fig1.subplots_adjust(left=0.165, right=0.988, top=0.74, bottom=0.15, wspace=0.68)
    out1 = PAPER / "figures/rq1_determination.pdf"
    fig1.savefig(out1)
    plt.close(fig1)
    print(f"wrote {out1.relative_to(ROOT)}")

    # ==================================================================
    # FIGURE 2: figures/recall.pdf
    # ==================================================================
    fig2, axes2 = plt.subplots(1, 2, figsize=(5.45, 2.02), sharey=True)
    col_map = {"model": C_BLUE, "dataset": C_ORANGE}
    for ax, ty, title in zip(axes2, ("model", "dataset"), ("Models (29 repos, 63 rels)", "Datasets (12 repos, 32 rels)")):
        labels = [x[0] for x in fig_recall[ty]]
        est = [x[1] for x in fig_recall[ty]]
        err_lo = [x[1] - x[2][0] for x in fig_recall[ty]]
        err_hi = [x[2][1] - x[1] for x in fig_recall[ty]]
        xs_tools = np.arange(len(labels), dtype=float)
        x_ast = float(len(labels)) + 0.55

        ax.bar(xs_tools, est, width=0.62, color=col_map[ty], zorder=2)
        ax.errorbar(xs_tools, est, yerr=[err_lo, err_hi], fmt="none", ecolor="#333333", elinewidth=0.7, capsize=1.5, capthick=0.7, zorder=3)

        # Divider and AST baseline bar
        ax.axvline(len(labels) - 0.22, color="#777777", linestyle="--", linewidth=0.65, zorder=1)
        ast_d = ast_strict[ty]
        ast_est = ast_d["estimate"]
        ast_ci = ast_d["ci_95"]
        ax.bar(
            [x_ast],
            [ast_est],
            width=0.66,
            color=C_DARK_TEAL,
            edgecolor="#163D39",
            linewidth=0.7,
            hatch="///",
            zorder=2,
        )
        ax.errorbar(
            [x_ast],
            [ast_est],
            yerr=[[ast_est - ast_ci[0]], [ast_ci[1] - ast_est]],
            fmt="none",
            ecolor="#163D39",
            elinewidth=0.8,
            capsize=1.8,
            capthick=0.8,
            zorder=3,
        )

        all_x = list(xs_tools) + [x_ast]
        all_labs = labels + ["AST baseline"]
        ax.set_xticks(all_x)
        ax.set_xticklabels(all_labs, rotation=42, ha="right", rotation_mode="anchor", fontsize=7.2)
        ax.get_xticklabels()[-1].set_fontweight("bold")
        ax.get_xticklabels()[-1].set_color("#163D39")

        ax.set_ylim(0, 1.03)
        ax.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
        ax.set_yticklabels(["0.00", "0.25", "0.50", "0.75", "1.00"])
        ax.set_xlim(-0.6, x_ast + 0.65)
        ax.grid(axis="y", linewidth=0.35, color="#dddddd", zorder=0)
        ax.set_title(title, loc="left", fontsize=8.0, fontweight="bold", pad=4)

    axes2[0].set_ylabel("Macro recall")
    fig2.subplots_adjust(left=0.105, right=0.99, top=0.89, bottom=0.41, wspace=0.07)
    out2 = PAPER / "figures/recall.pdf"
    fig2.savefig(out2)
    plt.close(fig2)
    print(f"wrote {out2.relative_to(ROOT)}")

    # ==================================================================
    # FIGURE 3: figures/rq3_audit.pdf
    # ==================================================================
    fig3, (ax3a, ax3b) = plt.subplots(1, 2, figsize=(5.45, 3.08), gridspec_kw={"width_ratios": [1.35, 1.0]})

    # --- Panel A: 100% stacked bar of all 9 AIBOM configs + AST baseline ---
    # Order matches table order (top to bottom), with AST baseline separated at bottom.
    p3_rows = []
    for t, _, short in aibom_tools:
        pt = per_tool_rq3[t]
        tot = pt["total"]
        p3_rows.append(
            (
                short,
                tot,
                pt["confirmed"] / tot * 100,
                pt["legacy_alias"] / tot * 100,
                pt["unsubstantiated"] / tot * 100,
                pt["invalid_out_of_scope_ai"] / tot * 100,
                pt["invalid_true_noise"] / tot * 100,
            )
        )
    ast_tot = ast_audit["emitted"]
    p3_rows.append(
        (
            "AST baseline",
            ast_tot,
            ast_audit["confirmed"] / ast_tot * 100,
            ast_audit["legacy_alias"] / ast_tot * 100,
            ast_audit["unsubstantiated"] / ast_tot * 100,
            0.0,
            ast_audit["invalid"] / ast_tot * 100,
        )
    )

    y3a = np.array([9.0, 8.0, 7.0, 6.0, 5.0, 4.0, 3.0, 2.0, 1.0, -0.35])
    seg3 = [
        ("Confirmed", C_BLUE),
        ("Legacy alias", C_TEAL),
        ("Unsubst.", C_GREY),
        ("Out-of-scope AI", C_ORANGE),
        ("True noise", C_CRIMSON),
    ]
    lefts3 = np.zeros(len(p3_rows))
    for s_idx, (s_lab, s_col) in enumerate(seg3):
        vals = np.array([r[s_idx + 2] for r in p3_rows])
        ax3a.barh(y3a, vals, left=lefts3, height=0.68, color=s_col, edgecolor="white", linewidth=0.35, label=s_lab, zorder=2)
        lefts3 += vals

    # Annotate total emitted record count neatly on right of each 100% bar
    for yi, row in zip(y3a, p3_rows):
        ax3a.text(101.8, yi, f"{row[1]:,}", ha="left", va="center", fontsize=6.4, color=C_DARK,
                  fontweight="bold" if row[0] == "AST baseline" else "normal")
    # Highlight key percentage inside AST baseline Confirmed segment
    ax3a.text(
        p3_rows[-1][2] / 2.0,
        y3a[-1],
        f"{p3_rows[-1][2]:.1f}%",
        ha="center",
        va="center",
        fontsize=6.5,
        color="white",
        fontweight="bold",
        zorder=3,
    )

    ax3a.axhline(0.32, color="#777777", linestyle="--", linewidth=0.6, zorder=1)
    ax3a.set_yticks(y3a)
    ax3a.set_yticklabels([r[0] for r in p3_rows], fontsize=6.8)
    ax3a.get_yticklabels()[-1].set_fontweight("bold")
    ax3a.get_yticklabels()[-1].set_color("#163D39")
    ax3a.set_xlim(0, 118)
    ax3a.set_ylim(-0.9, 9.65)
    ax3a.set_xticks([0, 25, 50, 75, 100])
    ax3a.set_xlabel("Share of emitted records (%)")
    ax3a.text(101.8, 9.55, "n", ha="left", va="bottom", fontsize=6.5, style="italic", color="#555555")
    ax3a.set_title("(a) Record audit breakdown", loc="left", fontsize=8.2, fontweight="bold", pad=27)
    ax3a.grid(axis="x", linewidth=0.35, color="#e0e0e0", zorder=0)
    ax3a.legend(
        loc="lower left",
        bbox_to_anchor=(-0.02, 1.02),
        ncol=3,
        frameon=False,
        handlelength=0.95,
        handletextpad=0.35,
        columnspacing=0.65,
        borderaxespad=0.0,
        fontsize=6.3,
    )

    # --- Panel B: Markdown detector ablation (log-scale paired horizontal bars) ---
    t01_pt = per_tool_rq3[t01_code]
    md_rec = fail_an["facts"]["aibomgen_recovered"]
    no_md = md_rec["records_without_markdown_inline_only"]
    no_md_dec = no_md["by_decision"]
    r_full = md_rec["model_recall_published"]["R"]
    r_nomd = md_rec["model_recall_without_markdown_inline_only_records"]["R"]
    r_ast = ast_strict["model"]["estimate"]

    assert no_md["records"] == sum(no_md_dec.values()) == 104
    assert no_md_dec["invalid"] == 33 and no_md_dec["confirmed"] == 41

    b_groups = [
        (
            f"aibomgen-cli\n(full)\nn={t01_pt['total']:,}, R={f2(r_full)}",
            t01_pt["invalid"],
            t01_pt["confirmed"],
        ),
        (
            f"aibomgen-cli\n(no Markdown)\nn={no_md['records']:,}, R={f2(r_nomd)}",
            no_md_dec["invalid"],
            no_md_dec["confirmed"],
        ),
        (
            f"AST baseline\n(strict)\nn={ast_audit['emitted']:,}, R={f2(r_ast)}",
            ast_audit["invalid"],
            ast_audit["confirmed"],
        ),
    ]
    y3b = np.array([2.0, 1.0, 0.0])
    bh = 0.28
    inv_vals = [g[1] for g in b_groups]
    conf_vals = [g[2] for g in b_groups]

    ax3b.barh(y3b + bh / 2 + 0.02, inv_vals, height=bh, color=C_CRIMSON, label="Invalid", zorder=2)
    ax3b.barh(y3b - bh / 2 - 0.02, conf_vals, height=bh, color=C_BLUE, label="Confirmed", zorder=2)

    for yi, iv, cv in zip(y3b, inv_vals, conf_vals):
        ax3b.text(iv * 1.22, yi + bh / 2 + 0.02, f"{iv:,}", ha="left", va="center", fontsize=6.6, color=C_CRIMSON, fontweight="bold")
        ax3b.text(cv * 1.22, yi - bh / 2 - 0.02, f"{cv:,}", ha="left", va="center", fontsize=6.6, color=C_BLUE, fontweight="bold")

    ax3b.axhline(0.5, color="#777777", linestyle="--", linewidth=0.6, zorder=1)
    ax3b.set_xscale("log")
    ax3b.set_xlim(1, 95000)
    ax3b.set_xticks([1, 10, 100, 1000, 10000])
    ax3b.xaxis.set_major_formatter(mticker.FuncFormatter(lambda x, _: f"{int(x):,}" if x >= 1 else ""))
    ax3b.xaxis.set_minor_locator(mticker.NullLocator())
    ax3b.set_yticks(y3b)
    ax3b.set_yticklabels([g[0] for g in b_groups], fontsize=6.6)
    ax3b.get_yticklabels()[-1].set_fontweight("bold")
    ax3b.get_yticklabels()[-1].set_color("#163D39")
    ax3b.set_ylim(-0.55, 2.55)
    ax3b.set_xlabel("Record count (log scale)")
    ax3b.set_title("(b) Markdown ablation", loc="left", fontsize=8.2, fontweight="bold", pad=27)
    ax3b.grid(axis="x", linewidth=0.35, color="#e0e0e0", zorder=0)
    ax3b.legend(
        loc="lower left",
        bbox_to_anchor=(-0.02, 1.02),
        ncol=2,
        frameon=False,
        handlelength=1.0,
        handletextpad=0.4,
        columnspacing=0.9,
        borderaxespad=0.0,
        fontsize=6.5,
    )

    fig3.subplots_adjust(left=0.17, right=0.985, top=0.77, bottom=0.13, wspace=0.48)
    out3 = PAPER / "figures/rq3_audit.pdf"
    fig3.savefig(out3)
    plt.close(fig3)
    print(f"wrote {out3.relative_to(ROOT)}")

    print("\nAll 6 tables and 3 figures generated cleanly with zero assertion failures.")


if __name__ == "__main__":
    main()
