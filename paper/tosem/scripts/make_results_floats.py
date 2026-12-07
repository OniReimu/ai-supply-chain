"""Generate the RQ1-RQ3 result floats of the TOSEM paper from the frozen analysis outputs.

Usage (from the repository root or anywhere):
    uv run --offline --with matplotlib python paper/tosem/scripts/make_results_floats.py [ANALYSIS_DIR]

Writes paper/tosem/tables/{binding,recall,audit,undetermined}.tex and paper/tosem/figures/recall.pdf.
Every number is read from ANALYSIS_DIR; nothing is typed by hand. The output audit is recomputed from
the per-record inputs and cross-checked against audit_summary.json, audit_sizing.json and bundle/audit.json;
any disagreement stops the script. Every emitted record has an audit decision (census): the records that only
aibomgen-cli emitted were first audited on a sample of 400 and then in full, and the sample is kept as a check.
"""
import json
import math
import sys
from collections import Counter, defaultdict
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PAPER = ROOT / "paper" / "tosem"
A = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "data/v2/exp005_study_analysis"
TOOL_CODES = ROOT / "experiments/EXP-2026-005/pipeline/tool_codes.json"

# Configurations in the order and wording of Table tab:generators (sections/design.tex).
# Key = recipe file in tool_codes.json; value = (table label, short figure label).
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
EXCLUDED = {"akumar-aibom_source-run.json"}  # supplementary in design.md, not in tab:generators


def load(rel):
    return json.loads((A / rel).read_text())


codes = json.loads(TOOL_CODES.read_text())
assert set(codes) == {r for r, _, _ in AIBOM + CONTROLS} | EXCLUDED, "tool_codes.json and the paper's table disagree"
AIBOM = [(codes[r], lab, short) for r, lab, short in AIBOM]
CONTROLS = [(codes[r], lab, short) for r, lab, short in CONTROLS]
TOOLS = AIBOM + CONTROLS
T01 = codes["aibomgen-cli_default.json"]

intervals = load("analysis/intervals.json")["result"]["domains"]
intervals_supp = load("analysis_supp/intervals.json")["result"]["domains"]
inv = {t: load(f"analysis/inventory_{t}.json")["result"] for t, _, _ in TOOLS}


def f2(x):  # half-up rounding for display (4/32 = 0.125 prints 0.13)
    return str(Decimal(repr(x)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def ci(dom):
    lo, hi = dom["interval"]
    return f"[{f2(lo)}, {f2(hi)}]"


def num(n):
    s = f"{n:,}"
    return s.replace(",", "{,}")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(f"wrote {path.relative_to(ROOT)}")


# ---------------------------------------------------------------- 1. binding.tex
CHANNELS = [("literal", "String literal"), ("constant", "Named constant"),
            ("config", "Committed configuration file"), ("cli", "Command-line argument"),
            ("environment", "Environment variable"), ("external", "Other external input")]
DEPTHS = [("same_expression", "Same expression"), ("intraprocedural", "Intraprocedural"),
          ("interprocedural", "Interprocedural"), ("framework", "Framework pass-through")]
c1 = {ty: inv[T01][ty]["c1"] for ty in ("model", "dataset")}
for ty in c1:
    assert set(c1[ty]["channels"]) <= {c for c, _ in CHANNELS}, f"unexpected channel in {ty}"
    assert set(c1[ty]["depths"]) <= {d for d, _ in DEPTHS}, f"unexpected depth in {ty}"
    assert c1[ty]["relations"] == c1[ty]["denominator"]


def share(ty, part, key):
    rec = c1[ty][part].get(key)
    if rec is None:
        return 0.0
    assert rec["denominator"] == c1[ty]["relations"]
    return rec["estimate"]


rows = []
for key, label in CHANNELS:
    sh = {ty: share(ty, "channels", key) for ty in c1}
    if all(v == 0 for v in sh.values()):
        continue
    cells = [label]
    for ty in ("model", "dataset"):
        dom = intervals[f"c1/{ty}/{key}"]
        assert abs(dom["estimate"] - sh[ty]) < 1e-9, (ty, key)
        cells += [f2(sh[ty]), ci(dom)]
    rows.append(cells)
depth_rows = []
for key, label in DEPTHS:
    depth_rows.append([label] + sum(([f2(share(ty, "depths", key)), ""] for ty in ("model", "dataset")), []))
anyrow = ["Any deep or external path"]
for ty in ("model", "dataset"):
    dom = intervals[f"c1_any_deep/{ty}"]
    assert abs(dom["estimate"] - c1[ty]["any_deep_or_external"]["estimate"]) < 1e-9
    anyrow += [f2(dom["estimate"]), ci(dom)]
nm, nd = c1["model"]["relations"], c1["dataset"]["relations"]
tex = [r"\begin{tabular}{@{}lllll@{}}", r"\toprule",
       rf" & \multicolumn{{2}}{{l}}{{Model ($n={nm}$)}} & \multicolumn{{2}}{{l}}{{Dataset ($n={nd}$)}} \\",
       r"\cmidrule(lr){2-3}\cmidrule(l){4-5}",
       r"Binding class & Share & 95\% interval & Share & 95\% interval \\", r"\midrule",
       r"\multicolumn{5}{@{}l}{\emph{Origin channel}} \\"]
tex += [" & ".join(r) + r" \\" for r in rows]
tex += [r"\midrule", r"\multicolumn{5}{@{}l}{\emph{Flow depth}} \\"]
tex += [" & ".join(r) + r" \\" for r in depth_rows]
tex += [r"\midrule", " & ".join(anyrow) + r" \\", r"\bottomrule", r"\end{tabular}", ""]
write(PAPER / "tables/binding.tex", "\n".join(tex))
BINDING_ROWS = rows + depth_rows + [anyrow]

# ---------------------------------------------------------------- 2. recall.tex
# Non-response bounds: every repository without an outcome gets recall 0 (lower) or 1 (upper).
# M_RETRIEVAL = screening non-respondents (as in bounds.json); M_ANNOTATION = screen-positive
# repositories lost at annotation (no reference inventory).
bounds = load("analysis/bounds.json")["result"]
c2b = bounds["C2"]
M_RETRIEVAL, M_ANNOTATION = 25, 8
assert abs(bounds["retrieval_nonresponse_rate"] - M_RETRIEVAL / 867) < 1e-12, bounds["retrieval_nonresponse_rate"]


def nonresponse(rec, m):
    n = rec["contributors"]
    lo, hi = rec["run_failure"]
    return lo * n / (n + m), (hi * n + m) / (n + m)


for ty in ("model", "dataset"):
    for tc, rec in c2b[ty].items():
        got = nonresponse(rec, M_RETRIEVAL)
        want = rec["retrieval_plus_run_failure"]
        assert all(abs(g - w) < 1e-9 for g, w in zip(got, want)), ("M=25 bound mismatch", ty, tc, got, want)
print(f"cross-check: M={M_RETRIEVAL} reproduces retrieval_plus_run_failure for "
      f"{sum(len(c2b[ty]) for ty in ('model', 'dataset'))} tool-type cells")
M_MISSING = M_RETRIEVAL + M_ANNOTATION

rec_rows, fig = [], {"model": [], "dataset": []}
den = {}
for t, label, short in TOOLS:
    rs = inv[t]["run_status_counts"]
    assert sum(rs.values()) == 89, (t, rs)
    cells = [label, str(rs["complete"])]
    for ty in ("model", "dataset"):
        dom = intervals[f"c2/{t}/{ty}"]
        s1 = inv[t][ty]["c2"]["s1"]
        assert abs(dom["estimate"] - s1["estimate"]) < 1e-9, (t, ty)
        den.setdefault(ty, (dom["denominator"], c1[ty]["relations"]))
        assert dom["denominator"] == den[ty][0]
        assert c2b[ty][t]["contributors"] == dom["denominator"], (t, ty)
        assert abs(c2b[ty][t]["sum_macro_recall"] / dom["denominator"] - dom["estimate"]) < 1e-9, (t, ty)
        blo, bhi = nonresponse(c2b[ty][t], M_MISSING)
        cells += [f2(dom["estimate"]), ci(dom), f"[{f2(blo)}, {f2(bhi)}]"]
        if short:
            fig[ty].append((short, dom["estimate"], dom["interval"]))
    rec_rows.append(cells)
(rm, relm), (rd, reld) = den["model"], den["dataset"]
tex = [r"\begin{tabular}{@{}l@{\hspace{8pt}}rllllll@{}}", r"\toprule",
       r" & & \multicolumn{3}{c}{Model} & \multicolumn{3}{c}{Dataset} \\",
       rf" & & \multicolumn{{3}}{{c}}{{({rm} repos., {relm} relations)}} & \multicolumn{{3}}{{c}}{{({rd} repos., {reld} relations)}} \\",
       r"\cmidrule(lr){3-5}\cmidrule(l){6-8}",
       r"Configuration & Runs & Rec. & 95\% int. & Bounds & Rec. & 95\% int. & Bounds \\", r"\midrule"]
tex += [" & ".join(r) + r" \\" for r in rec_rows[:len(AIBOM)]]
tex += [r"\midrule"] + [" & ".join(r) + r" \\" for r in rec_rows[len(AIBOM):]]
tex += [r"\bottomrule", r"\end{tabular}", ""]
write(PAPER / "tables/recall.tex", "\n".join(tex))

# ---------------------------------------------------------------- 3. audit.tex (recomputed)
outputs = load("bundle/outputs.json")
sites = load("bundle/sites.json")
decisions = [json.loads(line) for line in (A / "audit_decisions.jsonl").read_text().splitlines() if line.strip()]
sample = load("audit_T01_sample.json")
summary = load("audit_summary.json")
sizing = load("audit_sizing.json")["by_tool"]
extras = load("descriptive_extras.json")["ii_noncanonical_alias_matches"]
bundle_audit = load("bundle/audit.json")

K = lambda r: (r["repo"], r["type"], r["identity"])
recs = {(r["repo"], r["tool"], r["type"], r["identity"] if r["identity"] else r.get("raw_id")): r for r in outputs}
assert len(recs) == len(outputs), "bundle/outputs.json is not unique by audit key"
refids = {(s["repo"], s["type"], i["id"]) for s in sites if s["eligible"] and s["determined"] for i in s["identities"]}
dmap = {K(d): d for d in decisions}
assert len(dmap) == len(decisions)
census = {k for k, d in dmap.items() if d["part"] == "census"}
skeys = {tuple(k) for k in sample["keys"]}
assert skeys == {k for k, d in dmap.items() if d["part"] == "t01_sample"} and len(skeys) == sample["n"]
rest = {k for k, d in dmap.items() if d["part"] == "t01_rest"}


def is_a(r):
    return not isinstance(r["identity"], str) or not r["identity"] or not r["canonical"]


# legacy alias: non-canonical unnamespaced record whose identity is a whole token of the reason of an eligible,
# undetermined 'ambiguous alias' site in the same repo (rule of descriptive_extras item ii), minus prose words.
alias_reasons = defaultdict(list)
for s in sites:
    if s["eligible"] and not s["determined"] and s["reason"].lower().startswith("ambiguous alias"):
        alias_reasons[s["repo"]].append(s["reason"])
STOP = {"the", "model"}


def whole_token(tok, text):
    i = text.find(tok)
    while i >= 0:
        before = text[i - 1] if i > 0 else " "
        after = text[i + len(tok)] if i + len(tok) < len(text) else " "
        if not (before.isalnum() or before in "_-/.") and not (after.isalnum() or after in "_-/"):
            return True
        i = text.find(tok, i + 1)
    return False


def is_alias(r):
    idn = r["identity"]
    return (isinstance(idn, str) and idn and not r["canonical"] and "/" not in idn and idn.lower() not in STOP
            and any(whole_token(idn, reason) for reason in alias_reasons[r["repo"]]))


cnt = defaultdict(Counter)
resid_keys_by_tool = defaultdict(set)
for (repo, tool, ty, _), r in recs.items():
    c = cnt[tool]
    c["emitted"] += 1
    if is_a(r):
        c["a"] += 1
        c["malformed"] += not isinstance(r["identity"], str) or not r["identity"]
        if is_alias(r):
            c["alias"] += 1
    elif K(r) in refids:
        c["b"] += 1
    else:
        resid_keys_by_tool[tool].add(K(r))
keytools = defaultdict(set)
for tool, ks in resid_keys_by_tool.items():
    for k in ks:
        keytools[k].add(tool)
t01_only = {k for k, ts in keytools.items() if ts == {T01}}
N_T01 = len(t01_only)
assert N_T01 == summary["t01_only"]["population_keys"] and skeys | rest == t01_only and not skeys & rest
assert census | t01_only == set(keytools) == set(dmap), "a residual key has no audit decision, or a decision has no record"
for tool, ks in resid_keys_by_tool.items():
    for k in ks:
        cnt[tool]["res_" + dmap[k]["decision"]] += 1
        if k in t01_only:
            cnt[tool]["only_" + dmap[k]["decision"]] += 1
assert sum(cnt[T01]["only_" + d] for d in ("confirmed", "unsubstantiated", "invalid")) == N_T01

# alias cross-check against descriptive_extras item ii
alias_extras = Counter()
for k in extras["keys"]:
    for tool in k["tools"]:
        r = recs[(k["repo"], tool, k["type"], k["alias"])]
        assert is_a(r) and is_alias(r), ("extras alias not reproduced", k)
        alias_extras[tool] += 1
assert sum(alias_extras.values()) == extras["records_total"]
ALIAS_MISMATCH = {t: (cnt[t]["alias"], alias_extras[t]) for t in set(alias_extras) | {t for t in cnt if cnt[t]["alias"]}
                  if cnt[t]["alias"] != alias_extras[t] or extras["records_per_tool"].get(t, 0) != alias_extras[t]}
assert not ALIAS_MISMATCH, ("legacy alias recount differs from descriptive_extras", ALIAS_MISMATCH)

# T01 sample of 400 (audited before the full pass; reported only as a check on it)
Z = 1.959963984540054


def wilson(x, n):
    p = x / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


sdec = Counter(dmap[k]["decision"] for k in skeys)
n = len(skeys)
assert sdec["unresolved"] == 0 and sum(sdec.values()) == n
samp = {}
for d in ("confirmed", "unsubstantiated", "invalid"):
    lo, hi = wilson(sdec[d], n)
    js = summary["t01_only"]["sample_part"]["decisions"][d]
    assert js["sample_count"] == sdec[d] and abs(js["share"] - sdec[d] / n) < 1e-12
    assert abs(js["wilson95"][0] - lo) < 1e-9 and abs(js["wilson95"][1] - hi) < 1e-9
    assert abs(js["scaled_estimate"] - sdec[d] / n * N_T01) < 1e-9
    assert js["census_count"] == cnt[T01]["only_" + d] == summary["t01_only"]["census"][d]["count"]
    samp[d] = (sdec[d], sdec[d] / n, (lo, hi), sdec[d] / n * N_T01, (lo * N_T01, hi * N_T01))

# rows + cross-checks
audit_rows, checks = {}, []
for t, _, _ in TOOLS:
    c = cnt[t]
    emitted = c["emitted"]
    not_hub = c["a"] - c["alias"]
    conf_x = c["b"] + c["res_confirmed"]
    unsub_x = c["res_unsubstantiated"]
    inval_x = not_hub + c["res_invalid"]
    conf, unsub, inval = conf_x, unsub_x, inval_x
    assert conf + unsub + inval + c["alias"] == emitted, (t, "row does not add to Emitted")
    audit_rows[t] = dict(emitted=emitted, conf=conf, unsub=unsub, inval=inval, not_hub=not_hub, alias=c["alias"])
    # audit_sizing.json
    s = sizing.get(t, {})
    for mine, key in ((emitted, "total"), (c["a"], "a_malformed_or_noncanonical"), (c["b"], "b_matches_reference"),
                      (emitted - c["a"] - c["b"], "c_needs_source_inspection")):
        checks.append((t, f"audit_sizing.{key}", mine, s.get(key, 0)))
    # audit_summary.json (counts legacy alias inside invalid class a)
    ps = summary["per_tool"][t]
    checks.append((t, "audit_summary.a", c["a"], ps["a_invalid_mechanical_malformed_or_noncanonical"]))
    checks.append((t, "audit_summary.b", c["b"], ps["b_confirmed_reference_match"]))
    pooled = ps["combined_exact_types_pooled"]
    checks.append((t, "audit_summary.confirmed", conf_x, pooled["confirmed"]))
    checks.append((t, "audit_summary.unsubstantiated", unsub_x, pooled["unsubstantiated"]))
    checks.append((t, "audit_summary.invalid(incl. alias)", inval_x + c["alias"], pooled["invalid"]))
    # bundle/audit.json was locked before the full pass: it labels legacy alias 'unresolved' and the T01-only
    # keys outside the sample 'unresolved' ("not sampled"), so for T01 it is compared on the keys it decides.
    b = Counter()
    for r in bundle_audit:
        if r["tool"] == t and not str(r["reason"]).startswith("not sampled"):
            b[r["decision"]] += 1
    only = Counter()
    if t == T01:  # bundle also holds the 400 sampled keys; compare on the keys outside the T01-only group
        bs = Counter(r["decision"] for r in bundle_audit if r["tool"] == t and r.get("audit_part") == "t01_sample")
        b -= bs
        only = Counter({d: c["only_" + d] for d in ("confirmed", "unsubstantiated", "invalid")})
        checks.append((t, "bundle.t01_sample.invalid", sdec["invalid"], bs["invalid"]))
        checks.append((t, "bundle.t01_unsampled", len(rest),
                       sum(1 for r in bundle_audit if r["tool"] == t and str(r["reason"]).startswith("not sampled"))))
    checks.append((t, "bundle.confirmed", conf_x - only["confirmed"], b["confirmed"]))
    checks.append((t, "bundle.unsubstantiated", unsub_x - only["unsubstantiated"], b["unsubstantiated"]))
    checks.append((t, "bundle.invalid", inval_x - only["invalid"], b["invalid"]))
    checks.append((t, "bundle.unresolved(=legacy alias)", c["alias"], b["unresolved"]))
MISMATCH = [x for x in checks if x[2] != x[3]]
print(f"audit cross-checks: {len(checks)} comparisons, {len(MISMATCH)} mismatches")
for x in MISMATCH:
    print("  MISMATCH", x)
assert not MISMATCH, "audit recount disagrees with an analysis output; not choosing silently"


rt = audit_rows[T01]
tex = [r"\begin{tabular}{@{}lrrrrrr@{}}", r"\toprule",
       r" & & & Unsub- & & No Hub & Legacy \\",
       r"Configuration & Emitted & Confirmed & stantiated & Invalid & form & alias \\",
       r"\midrule"]
audit_plain = []
for i, (t, label, _) in enumerate(TOOLS):
    if i == len(AIBOM):
        tex.append(r"\midrule")
    r = audit_rows[t]
    cells = [label, num(r["emitted"]), num(r["conf"]), num(r["unsub"]), num(r["inval"]), num(r["not_hub"]), num(r["alias"])]
    tex.append(" & ".join(cells) + r" \\")
    audit_plain.append(cells)
tex += [r"\bottomrule", r"\end{tabular}", ""]
write(PAPER / "tables/audit.tex", "\n".join(tex))

# ---------------------------------------------------------------- 4. undetermined.tex
und = load("descriptive_extras.json")["i_undetermined_by_reason_prefix"]
REASONS = [("missing external value/config", "Value supplied outside the source"),
           ("ambiguous alias", "Unnamespaced legacy alias"),
           ("codebook ambiguity", "Codebook ambiguity"),
           ("missing dependency source/default", "Missing dependency source or default"),
           ("insufficient evidence", "Insufficient evidence")]
TYPES = ("model", "dataset", "unknown")
assert und["overall"]["other"]["count"] == 0 and all(und["by_type"][ty]["other"] == 0 for ty in TYPES)
assert set(und["overall"]) == {k for k, _ in REASONS} | {"other"}
urows = []
for key, lab in REASONS:
    vals = [und["by_type"][ty][key] for ty in TYPES]
    assert sum(vals) == und["overall"][key]["count"]
    urows.append([lab] + [num(v) for v in vals] + [num(und["overall"][key]["count"])])
doms = [intervals_supp[f"c3/type/{ty}"] for ty in TYPES] + [intervals_supp["c3/all"]]
nund = [und["by_type"][ty]["n"] for ty in TYPES] + [und["n_undetermined_eligible"]]
for d, nu in zip(doms, nund):
    assert d["raw_numerator"] == nu, (d["raw_numerator"], nu)
assert sum(nund[:3]) == nund[3]
elig = ["Eligible sites"] + [num(d["raw_denominator"]) for d in doms]
undrow = ["Undetermined"] + [num(nu) for nu in nund]
sharerow = ["Undetermined share"] + [f2(d["estimate"]) for d in doms]
cirow = ["\\quad 95\\% interval"] + [ci(d) for d in doms]
tex = [r"\begin{tabular}{@{}lrrrr@{}}", r"\toprule",
       r"Leading reason & Model & Dataset & Unknown type & All \\", r"\midrule"]
tex += [" & ".join(r) + r" \\" for r in urows]
tex += [r"\midrule"] + [" & ".join(r) + r" \\" for r in (undrow, elig, sharerow, cirow)]
tex += [r"\bottomrule", r"\end{tabular}", ""]
write(PAPER / "tables/undetermined.tex", "\n".join(tex))

# ---------------------------------------------------------------- 5. figures/recall.pdf
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 8, "axes.labelsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
                     "pdf.fonttype": 42, "font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"], "axes.spines.top": False,
                     "axes.spines.right": False, "axes.linewidth": 0.6})
W = 5.4
H = 1.7  # W/H = 4.7 (1.15 in) clips the rotated tick labels at 8 pt; this is the flattest height that fits them
COL = {"model": "#3B6EA8", "dataset": "#C8783C"}
figr, axes = plt.subplots(1, 2, figsize=(W, H), sharey=True)
for ax, ty, title in zip(axes, ("model", "dataset"), ("Models", "Datasets")):
    labels = [x[0] for x in fig[ty]]
    est = [x[1] for x in fig[ty]]
    err = [[x[1] - x[2][0] for x in fig[ty]], [x[2][1] - x[1] for x in fig[ty]]]
    xs = range(len(labels))
    ax.bar(xs, est, width=0.62, color=COL[ty], zorder=2)
    ax.errorbar(xs, est, yerr=err, fmt="none", ecolor="#333333", elinewidth=0.7, capsize=1.6, capthick=0.7, zorder=3)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(labels, rotation=45, ha="right", rotation_mode="anchor")
    ax.set_ylim(0, 1)
    ax.set_yticks([0, 0.5, 1])
    ax.tick_params(length=2, width=0.6, pad=1.5)
    ax.set_xlim(-0.6, len(labels) - 0.4)
    ax.grid(axis="y", linewidth=0.4, color="#dddddd", zorder=0)
    ax.text(0.99, 0.97, title, transform=ax.transAxes, ha="right", va="top")
axes[0].set_ylabel("Recall")
figr.subplots_adjust(left=0.08, right=0.995, top=0.96, bottom=0.47, wspace=0.06)
out = PAPER / "figures/recall.pdf"
out.parent.mkdir(parents=True, exist_ok=True)
figr.savefig(out)
print(f"wrote {out.relative_to(ROOT)} ({W} x {H} in)")

# ---------------------------------------------------------------- plain-text echo for checking
print("\n== binding ==")
for r in BINDING_ROWS:
    print(" | ".join(x for x in r))
print(f"\n== recall ==  (Bounds: M={M_MISSING} repositories without an outcome at 0 / 1)")
for r in rec_rows:
    print(" | ".join(r))
print("\n== C3 envelopes in bounds.json (record only, not tabulated) ==")
c3 = bounds["C3"]
print("keys besides all_ineligible:", [k for k in c3 if k != "all_ineligible"])
for k in c3:
    if k == "all_ineligible":
        continue
    v = c3[k]
    if isinstance(v, dict):
        for kk in ("overall", "type:model", "type:dataset"):
            print(f"  C3.{k}.{kk} = {v.get(kk)}")
    else:
        print(f"  C3.{k} = {v}")
print("\n== audit ==  (Emitted | Confirmed | Unsubst. | Invalid | not Hub form | Legacy alias)")
for r in audit_plain:
    print(" | ".join(r))
for t, _, _ in AIBOM:
    r = audit_rows[t]
    print(f"  {t}: invalid share {(r['inval'])/r['emitted']:.4f}; invalid or legacy alias {(r['inval']+r['alias'])/r['emitted']:.4f}")
print(f"records that only {T01} emitted: {N_T01} keys, census; sample of {n} kept as a check")
for d in ("invalid", "unsubstantiated", "confirmed"):
    x, p, (lo, hi), sc, (slo, shi) = samp[d]
    cx = cnt[T01]["only_" + d]
    print(f"  {d}: census {cx} = {cx/N_T01:.4f}; sample {x}/{n} = {p:.4f} Wilson [{lo:.4f}, {hi:.4f}], scaled {sc:.1f} [{slo:.1f}, {shi:.1f}]")
print("\n== undetermined ==")
for r in urows + [undrow, elig, sharerow, cirow]:
    print(" | ".join(r))
