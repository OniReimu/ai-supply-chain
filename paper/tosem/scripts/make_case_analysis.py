"""Case and failure analysis for the TOSEM paper (RQ2 misses, RQ3 output audit, motivating-example candidates).

Usage (from anywhere; standard library only, read-only over the data):
    uv run --offline python paper/tosem/scripts/make_case_analysis.py [ANALYSIS_DIR]

Reads the frozen analysis directory (default data/v2/exp005_study_analysis), the raw generator outputs that the
frozen adapter read (data/v2/exp005_local/study-1/<recipe>/<repo>/out), and the frozen source checkouts of the
89 repositories (located through audit_presplit.json:scope, or the repository's discovery/A run directory).
Writes architecture-review/failure-analysis.json, architecture-review/failure-analysis.md,
architecture-review/facts-for-prose.md, paper/tosem/tables/audit_causes.tex and paper/tosem/tables/misses.tex. No network, no model
calls, no new labels: every grouping below is a regrouping of fields that already exist, and every number is
computed here. The script is deterministic (no clock, no randomness).
"""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[3]
A = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "data/v2/exp005_study_analysis"
RAW = ROOT / "data/v2/exp005_local/study-1"
RUNS = ROOT / "experiments/EXP-2026-005/annotation/.deployment/study-e5b58dbfb3ba43fd9b36c257bd52f33c/runs"
TOOL_CODES = ROOT / "experiments/EXP-2026-005/pipeline/tool_codes.json"
AUDIT_TEX = ROOT / "paper/tosem/tables/audit.tex"
OUT_JSON = ROOT / "architecture-review/failure-analysis.json"
OUT_MD = ROOT / "architecture-review/failure-analysis.md"


def rel(p):
    return Path(p).resolve().relative_to(ROOT).as_posix()


def load(name):
    return json.loads((A / name).read_text())


# ------------------------------------------------------------------ configurations (labels as in make_results_floats.py)
AIBOM_RECIPES = [
    ("aibomgen-cli_default.json", "aibomgen-cli, default", r"\texttt{aibomgen-cli}, default"),
    ("airom_pinned-rules.json", "airom, pinned rules", r"\texttt{airom}, pinned rules"),
    ("cdxgen_aibom.json", "cdxgen, AIBOM mode", r"\texttt{cdxgen}, AIBOM mode"),
    ("cdxgen_t-ai.json", "cdxgen, T-AI mode", r"\texttt{cdxgen}, T-AI mode"),
    ("deltacodec-aibom-cli_default.json", "deltacodec-aibom-cli, default", r"\texttt{deltacodec-aibom-cli}, default"),
    ("hts-aibom_default.json", "hts-aibom, default", r"\texttt{hts-aibom}, default"),
    ("operational-aibom_default.json", "operational-aibom, default", r"\texttt{operational-aibom}, default"),
    ("trusera-ai-bom_default.json", "trusera-ai-bom, default", r"\texttt{trusera-ai-bom}, default"),
    ("trusera-ai-bom_deep.json", "trusera-ai-bom, --deep", r"\texttt{trusera-ai-bom}, \texttt{--deep}"),
]
CONTROL_RECIPES = [
    ("aisbom_default.json", "aisbom (control)", r"\texttt{aisbom}"),
    ("cdxgen_default.json", "cdxgen, default SBOM (control)", r"\texttt{cdxgen}, default SBOM"),
    ("pip-audit_default.json", "pip-audit (control)", r"\texttt{pip-audit}"),
    ("syft_default.json", "syft (control)", r"\texttt{syft}"),
    ("trivy_default.json", "trivy (control)", r"\texttt{trivy}"),
]
SUPPLEMENTARY = ("akumar-aibom_source-run.json", "akumar-aibom, source run (supplementary, not in the paper)")
codes = json.loads(TOOL_CODES.read_text())
assert set(codes) == {r for r, _, _ in AIBOM_RECIPES + CONTROL_RECIPES} | {SUPPLEMENTARY[0]}
RECIPE = {codes[r]: r for r in codes}
LABEL = {codes[r]: lab for r, lab, _ in AIBOM_RECIPES + CONTROL_RECIPES}
LABEL[codes[SUPPLEMENTARY[0]]] = SUPPLEMENTARY[1]
TEXLABEL = {codes[r]: tex for r, _, tex in AIBOM_RECIPES + CONTROL_RECIPES}
AIBOM = [codes[r] for r, _, _ in AIBOM_RECIPES]
CONTROLS = [codes[r] for r, _, _ in CONTROL_RECIPES]
PAPER_TOOLS = AIBOM + CONTROLS
T01 = codes["aibomgen-cli_default.json"]
ALL_TOOLS = sorted(codes.values())

# ------------------------------------------------------------------ inputs
outputs = load("bundle/outputs.json")
sites = load("bundle/sites.json")
runs = load("bundle/runs.json")
bundle_audit = load("bundle/audit.json")
decisions = [json.loads(x) for x in (A / "audit_decisions.jsonl").read_text().splitlines() if x.strip()]
summary = load("audit_summary.json")
sizing = load("audit_sizing.json")
extras = load("descriptive_extras.json")
presplit = load("audit_presplit.json")
prov = load("reference/site_provenance.json")
agreement = load("agreement.json")
inventories = {t: load(f"analysis/inventory_{t}.json")["result"] for t in ALL_TOOLS}
repos89 = sorted((A / "repos89.txt").read_text().strip().split(","))
assert len(repos89) == 89

A_REL = rel(A)


# ------------------------------------------------------------------ frozen source checkouts
scope = presplit["scope"]


def run_dir(repo):
    if repo in scope:
        return Path(scope[repo]["run"])
    base = RUNS / repo / "discovery" / "A"
    cands = sorted(p for p in base.iterdir() if (p / "source").is_dir() and (p / "checkout.json").is_file())
    assert len(cands) == 1, (repo, cands)
    return cands[0]


DENIED_ROOTS = (".git", ".codex", ".agents", ".agent", ".gemini", ".claude")
DENIED_BASENAMES = ("AGENTS.md", "GEMINI.md", "CLAUDE.md", "SKILL.md")
_files_cache = {}


def files(repo):
    """In-scope text files of the frozen checkout (same scope rule as the output audit's view.py / lib.py)."""
    if repo in _files_cache:
        return _files_cache[repo]
    run = run_dir(repo)
    ck = json.loads((run / "checkout.json").read_text())
    out = []
    for relp in sorted(ck["files"]):
        p = Path(relp)
        if p.parts[0] in DENIED_ROOTS or p.name in DENIED_BASENAMES:
            continue
        try:
            b = (run / "source" / relp).read_bytes()
        except OSError:
            continue
        if b"\x00" in b[:8192]:
            continue
        out.append((relp, b.decode("utf-8", "replace").splitlines()))
    if len(_files_cache) > 3:
        _files_cache.clear()
    _files_cache[repo] = out
    return out


def checkout_sha(repo):
    return json.loads((run_dir(repo) / "checkout.json").read_text())["sha"]


def file_lines(repo, relp):
    for f, lines in files(repo):
        if f == relp:
            return lines
    return None


def find_literal(repo, needle):
    return [(f, i + 1) for f, lines in files(repo) for i, line in enumerate(lines) if needle in line]


def ext(path):
    name = path.rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[-1].lower() if "." in name else "(none)"


# ------------------------------------------------------------------ Part B: one label per emitted record
K = lambda r: (r["repo"], r["type"], r["identity"])
recs = {(r["repo"], r["tool"], r["type"], r["identity"] if r["identity"] else r.get("raw_id")): r for r in outputs}
assert len(recs) == len(outputs) == 12391
refids = {(s["repo"], s["type"], i["id"]) for s in sites if s["eligible"] and s["determined"] for i in s["identities"]}
dmap = {K(d): d for d in decisions}
assert len(dmap) == len(decisions)

# legacy alias rule, copied from make_results_floats.py (descriptive_extras item ii)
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


def is_a(r):
    return not isinstance(r["identity"], str) or not r["identity"] or not r["canonical"]


def is_alias(r):
    idn = r["identity"]
    return (isinstance(idn, str) and idn and not r["canonical"] and "/" not in idn and idn.lower() not in STOP
            and any(whole_token(idn, reason) for reason in alias_reasons[r["repo"]]))


def label(r):
    if is_a(r):
        if is_alias(r):
            return "legacy_alias", "legacy_alias", "rule (a'): legacy alias"
        if not isinstance(r["identity"], str) or not r["identity"]:
            return "invalid", "malformed", "rule (a): malformed"
        return "invalid", "malformed_or_noncanonical", "rule (a): non-canonical"
    if K(r) in refids:
        return "confirmed", "matches_locked_reference", "rule (b): reference match"
    d = dmap[K(r)]
    return d["decision"], d["reason_tag"], f"LLM audit ({d['part']})"


LAB = {k: label(r) for k, r in recs.items()}
dec_tool = defaultdict(Counter)
tag_tool = defaultdict(Counter)
for k, (d, t, _) in LAB.items():
    dec_tool[k[1]][d] += 1
    tag_tool[k[1]][f"{d}:{t}"] += 1
ALL_TAGS = sorted({f"{d}:{t}" for d, t, _ in LAB.values()})

# residual keys and the tools that share them
keytools = defaultdict(set)
for k, r in recs.items():
    if LAB[k][2].startswith("LLM audit"):
        keytools[K(r)].add(k[1])
assert set(keytools) == set(dmap), "a judged key has no residual record or vice versa"
residual_records = sum(len(v) for v in keytools.values())
keys_by_ntools = Counter(len(v) for v in keytools.values())

# cross-check 1: bundle/audit.json (locked before the 2026-12-04 full pass)
bkey = lambda r: (r["repo"], r["tool"], r["type"], r["identity"] if r["identity"] else r.get("raw_id"))
bmap = {bkey(r): r for r in bundle_audit}
assert set(bmap) == set(recs)
bundle_cmp = Counter()
for k, b in bmap.items():
    d, t, how = LAB[k]
    if str(b["reason"]).startswith("not sampled"):
        bundle_cmp["bundle 'not sampled', decided in the full pass"] += 1
    elif d == "legacy_alias":
        bundle_cmp["legacy alias = bundle 'unresolved'" if b["decision"] == "unresolved" else "legacy alias MISMATCH"] += 1
    elif b["decision"] == d and (b["reason"] == t or (t == "matches_locked_reference" and b["reason"] == "matches locked reference")):
        bundle_cmp["same decision and tag"] += 1
    else:
        bundle_cmp[f"MISMATCH bundle {b['decision']}:{b['reason']} vs {d}:{t}"] += 1

# cross-check 2: paper/tosem/tables/audit.tex
tex_rows = {}
for line in AUDIT_TEX.read_text().splitlines():
    cells = [c.strip() for c in line.rstrip("\\ ").split(" & ")]
    if len(cells) == 7 and cells[0] in TEXLABEL.values():
        t = next(t for t, v in TEXLABEL.items() if v == cells[0])
        tex_rows[t] = [int(c.replace("{,}", "")) for c in cells[1:]]
assert set(tex_rows) == set(PAPER_TOOLS), "audit.tex rows not parsed"
recon = {}
for t in PAPER_TOOLS:
    c, tg = dec_tool[t], tag_tool[t]
    mine = [sum(c.values()), c["confirmed"], c["unsubstantiated"], c["invalid"],
            tg["invalid:malformed"] + tg["invalid:malformed_or_noncanonical"], c["legacy_alias"]]
    recon[t] = {"computed": mine, "audit_tex": tex_rows[t], "match": mine == tex_rows[t]}
RECON_OK = all(v["match"] for v in recon.values())
paper_total = sum(recon[t]["computed"][0] for t in PAPER_TOOLS)

# cause taxonomy: pure regrouping of existing (decision, reason_tag) pairs
CAUSES = [
    ("C1", "Malformed record: no identity string at all",
     ["invalid:malformed"]),
    ("C2", "Bare word or name without a Hub namespace",
     ["invalid:malformed_or_noncanonical"]),
    ("C3", "Namespace-shaped string that is not a Hub repository (path, URL piece, file name, other platform or API)",
     ["invalid:non_hub_string"]),
    ("C4", "Real Hub repository recorded wrongly (dataset/Space emitted as model, or altered spelling)",
     ["invalid:wrong_type", "invalid:other"]),
    ("C5", "Plausible identity named only in documentation, comments or agent files",
     ["unsubstantiated:doc_or_comment_only", "unsubstantiated:agent_instruction_only"]),
    ("C6", "Plausible identity in code without a shown route to a loader, or absent from the source",
     ["unsubstantiated:other", "unsubstantiated:dynamic_or_absent"]),
]
NOT_CAUSES = {"confirmed:matches_locked_reference": "confirmed", "confirmed:code_load": "confirmed",
              "confirmed:config_to_loader": "confirmed", "legacy_alias:legacy_alias": "legacy alias (listed separately)"}
TAG2CAUSE = {tag: cid for cid, _, tags in CAUSES for tag in tags}
assert set(ALL_TAGS) <= set(TAG2CAUSE) | set(NOT_CAUSES), set(ALL_TAGS) - set(TAG2CAUSE) - set(NOT_CAUSES)
cause_tool = {t: Counter() for t in ALL_TOOLS}
for k, (d, tg, _) in LAB.items():
    cause_tool[k[1]][TAG2CAUSE.get(f"{d}:{tg}", NOT_CAUSES.get(f"{d}:{tg}"))] += 1

# raw generator outputs: rebuild the adapter's record set per cell and keep each component's own evidence
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)?$")
CDX_TYPES = {"machine-learning-model": "model", "data": "dataset"}
PREFIXES = ("hf://", "https://huggingface.co/", "http://huggingface.co/", "huggingface.co/")


def canon(text, kind):
    """experiments/EXP-2026-005/generators/local/adapt.py:canon without the revision handling."""
    s = unquote(str(text)).strip()
    if s.startswith("pkg:huggingface/"):
        s, _, query = s[len("pkg:huggingface/"):].partition("?")
        s = s.partition("@")[0]
        if "/datasets" in unquote(query):
            kind = "dataset"
    for p in PREFIXES:
        if s.startswith(p):
            s = s[len(p):]
            break
    if s.startswith("datasets/"):
        s, kind = s[len("datasets/"):], "dataset"
    elif s.startswith("models/"):
        s = s[len("models/"):]
    m = re.match(r"^([^/]+/[^/]+)/(?:tree|blob|resolve)/([^/]+)", s)
    if m:
        s = m.group(1)
    if not ID_RE.match(s):
        return (kind, str(text).strip()) if str(text).strip() else None
    return (kind, s)


def walk_components(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "components" and isinstance(value, list):
                found.extend(c for c in value if isinstance(c, dict))
            walk_components(value, found)
    elif isinstance(node, list):
        for value in node:
            walk_components(value, found)


def raw_records(tool, repo):
    """{(type, identity|raw): [component evidence dicts]} for one cell, following adapt.py."""
    out_dir = RAW / RECIPE[tool].removesuffix(".json") / repo / "out"
    res = defaultdict(list)
    if not out_dir.is_dir():
        return res
    for f in sorted(out_dir.rglob("*.json")):
        try:
            doc = json.loads(f.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        frel = f.relative_to(out_dir).as_posix()
        if tool == codes["deltacodec-aibom-cli_default.json"]:
            kinds = {"ai_model": "model", "dataset": "dataset"}
            for e in doc.get("elements") or []:
                if isinstance(e, dict) and e.get("type") in kinds and e.get("name"):
                    r = canon(e["name"], kinds[e["type"]])
                    if r:
                        res[r].append({"file": frel, "loc": [e.get("filePath")],
                                       "prop": f"isTrainingScript={e.get('isTrainingScript')}, modelSource={e.get('modelSource')}"})
            continue
        if tool == codes["akumar-aibom_source-run.json"]:
            for key, kind, fields in (("models", "model", ("model", "name")), ("datasets", "dataset", ("dataset", "name"))):
                for item in doc.get(key) or []:
                    if isinstance(item, dict):
                        for fld in fields:
                            if item.get(fld):
                                r = canon(item[fld], kind)
                                if r:
                                    res[r].append({"file": frel, "loc": [], "prop": ""})
            continue
        comps = []
        walk_components(doc, comps)
        meta = doc.get("metadata", {}).get("component") if isinstance(doc.get("metadata"), dict) else None
        if isinstance(meta, dict):
            comps.append(meta)
        for c in comps:
            kind = CDX_TYPES.get(c.get("type"))
            if kind is None:
                continue
            props = {p.get("name"): p.get("value") for p in c.get("properties", []) if isinstance(p, dict)}
            purl = c.get("purl") or ""
            if purl.startswith("pkg:huggingface/") and "/datasets" in unquote(purl.partition("?")[2]):
                kind = "dataset"
            ident = (c.get("evidence") or {}).get("identity") if isinstance(c.get("evidence"), dict) else None
            ident = ident if isinstance(ident, list) else [ident] if isinstance(ident, dict) else []
            strings = [c.get("name"), purl if purl.startswith("pkg:huggingface/") else None,
                       props.get("trusera:model_name"), props.get("airom:model.id"),
                       *(i.get("concludedValue") for i in ident if isinstance(i, dict))]
            occ = (c.get("evidence") or {}).get("occurrences") if isinstance(c.get("evidence"), dict) else None
            locs = []
            for o in occ or []:
                if isinstance(o, dict) and o.get("location"):
                    locs.append(o["location"] + (f":{o['line']}" if o.get("line") is not None else ""))
            if props.get("trusera:source_location"):
                locs.append(props["trusera:source_location"].removeprefix("/work/target/"))
            info = {"file": frel, "loc": locs, "props": props}
            for s in strings:
                if s:
                    r = canon(s, kind)
                    if r:
                        res[r].append(info)
    return res


def prop_value(tool, infos):
    """The property each tool uses to say why it emitted a component (read, not interpreted)."""
    vals = set()
    for info in infos:
        p = info.get("props", {})
        if tool == T01:
            for m in re.finditer(r"([A-Za-z_]+) at line \d+", p.get("aibomgen.evidence", "") or ""):
                vals.add(m.group(1))
        elif tool == codes["airom_pinned-rules.json"]:
            vals.add(p.get("airom:kind"))
        elif tool in (codes["cdxgen_aibom.json"], codes["cdxgen_t-ai.json"]):
            vals.add(p.get("cdx:ai:source"))
        elif tool == codes["hts-aibom_default.json"]:
            vals.add(p.get("aibom:rule_id"))
        elif tool == codes["operational-aibom_default.json"]:
            vals.add(p.get("operational-aibom:component-type"))
        elif tool in (codes["trusera-ai-bom_default.json"], codes["trusera-ai-bom_deep.json"]):
            vals.add(f"{p.get('trusera:source')}/{p.get('trusera:usage_type')}")
        elif tool == codes["deltacodec-aibom-cli_default.json"]:
            vals.add(info.get("prop"))
    vals.discard(None)
    return sorted(vals)


PROP_NAME = {T01: "detector kinds in aibomgen.evidence ('<kind> at line N')",
             codes["airom_pinned-rules.json"]: "airom:kind", codes["cdxgen_aibom.json"]: "cdx:ai:source",
             codes["cdxgen_t-ai.json"]: "cdx:ai:source", codes["hts-aibom_default.json"]: "aibom:rule_id",
             codes["operational-aibom_default.json"]: "operational-aibom:component-type",
             codes["trusera-ai-bom_default.json"]: "trusera:source/trusera:usage_type",
             codes["trusera-ai-bom_deep.json"]: "trusera:source/trusera:usage_type",
             codes["deltacodec-aibom-cli_default.json"]: "isTrainingScript, modelSource of the SPDX element"}

RAWINFO = {}
raw_join = Counter()
for tool in ALL_TOOLS:
    for repo in repos89:
        rr = raw_records(tool, repo)
        for (ty, s), infos in rr.items():
            k = (repo, tool, ty, s)
            if k in recs:
                RAWINFO[k] = infos
        raw_join["raw keys"] += len(rr)
for k in recs:
    raw_join["records joined to a raw component" if k in RAWINFO else "records without a raw component"] += 1
prop_by_tool = {}
for tool in PROP_NAME:
    tab = defaultdict(Counter)
    for k in recs:
        if k[1] != tool:
            continue
        vals = prop_value(tool, RAWINFO.get(k, [])) or ["(none)"]
        for v in vals:
            tab[v][LAB[k][0]] += 1
    prop_by_tool[tool] = {v: dict(c) for v, c in sorted(tab.items(), key=lambda x: -sum(x[1].values()))}

# top emitted strings of class (a), verbatim
top_a = {}
for t in AIBOM + CONTROLS + [codes[SUPPLEMENTARY[0]]]:
    c = Counter(k[3] for k in recs if k[1] == t and LAB[k][1] in ("malformed", "malformed_or_noncanonical"))
    top_a[t] = c.most_common(8)
type_canon = {t: Counter(f"{r['type']}/{'canonical' if r['canonical'] else 'non-canonical'}" for r in outputs if r["tool"] == t)
              for t in ALL_TOOLS}

# T01: the files behind its records (pre-split literal hits of the residual records, audit_presplit.json)
DOC_EXT = {".md", ".rst", ".txt", ".html", ".tex", ".bib", ".cff", ".markdown"}
t01_hitkind = Counter()
t01_hitkind_dec = defaultdict(Counter)
for r in presplit["records"]:
    if r["tool"] != T01:
        continue
    exts = {ext(h["file"]) for h in r["hits"]}
    if not exts:
        kind = "string absent from in-scope files"
    elif exts <= DOC_EXT:
        kind = "only in documentation/text files"
    elif exts & {".py", ".ipynb"}:
        kind = "in at least one .py/.ipynb file"
    else:
        kind = "only in other files (config, shell, data)"
    t01_hitkind[kind] += 1
    t01_hitkind_dec[kind][dmap[(r["repo"], r["type"], r["identity"])]["decision"]] += 1
t01_markdown_only = Counter(LAB[k][0] for k in recs if k[1] == T01 and prop_value(T01, RAWINFO[k]) == ["markdown_inline"])

# trusera --deep versus default: what the extra records are
T14, T15 = codes["trusera-ai-bom_deep.json"], codes["trusera-ai-bom_default.json"]
deep_only = [k for k in recs if k[1] == T14 and (k[0], T15, k[2], k[3]) not in recs]
default_only = [k for k in recs if k[1] == T15 and (k[0], T14, k[2], k[3]) not in recs]
deep_extra = {"deep_records": dec_tool[T14].total(), "default_records": dec_tool[T15].total(),
              "deep_only_records": len(deep_only), "default_only_records": len(default_only),
              "deep_only_by_decision": dict(Counter(LAB[k][0] for k in deep_only)),
              "deep_only_by_source": dict(Counter(v for k in deep_only for v in prop_value(T14, RAWINFO[k])))}

# hts-aibom: Hugging Face rules that fire, and what the record carries
HTS = codes["hts-aibom_default.json"]
hts_hf = {}
for k in recs:
    if k[1] == HTS:
        for v in prop_value(HTS, RAWINFO[k]):
            if "huggingface" in v:
                hts_hf.setdefault(v, {"records": 0, "repos": set(), "emitted_strings": Counter()})
                hts_hf[v]["records"] += 1
                hts_hf[v]["repos"].add(k[0])
                hts_hf[v]["emitted_strings"][k[3]] += 1
ref_ds_repos = {s["repo"] for s in sites if s["determined"] and s["type"] == "dataset"}
hts_hf_out = {v: {"records": x["records"], "repositories": len(x["repos"]),
                  "repositories_with_a_reference_dataset_identity": len(x["repos"] & ref_ds_repos),
                  "emitted_strings": dict(x["emitted_strings"])} for v, x in sorted(hts_hf.items())}

# ------------------------------------------------------------------ Part C: misses
complete = {(r["repo"], r["tool"]) for r in runs if r["status"] == "complete"}
G = defaultdict(set)          # canonical identities scored (complete runs only), as score_inventory.outputs
EMIT_ALL = defaultdict(list)  # every record of a cell, any form
for r in outputs:
    EMIT_ALL[(r["repo"], r["tool"])].append(r)
    if r["canonical"] and (r["repo"], r["tool"]) in complete:
        G[(r["repo"], r["tool"], r["type"])].add(r["identity"])
REL = defaultdict(list)
for s in sites:
    if s["determined"]:
        assert s["eligible"]
        for i in s["identities"]:
            REL[(s["repo"], s["type"], i["id"])].append(s)
RELS = sorted(REL)
PROV = {(p["repo"], p["site"]): p for p in prov}
det = {x: [t for t in AIBOM if x[2] in G[(x[0], t, x[1])]] for x in RELS}
det_ctrl = {x: [t for t in CONTROLS if x[2] in G[(x[0], t, x[1])]] for x in RELS}

# reproduce S1 recall of every configuration (analysis/inventory_T*.json result.<type>.c2.s1.numerator)
recall_check = {}
for t in ALL_TOOLS:
    for ty in ("model", "dataset"):
        repos = sorted({x[0] for x in RELS if x[1] == ty})
        num = sum(sum(x[2] in G[(rp, t, ty)] for x in RELS if x[0] == rp and x[1] == ty)
                  / sum(1 for x in RELS if x[0] == rp and x[1] == ty) for rp in repos)
        ref = inventories[t][ty]["c2"]["s1"]
        recall_check[f"{t}/{ty}"] = {"numerator": num, "inventory_numerator": ref["numerator"],
                                     "denominator": len(repos), "match": abs(num - ref["numerator"]) < 1e-9}
assert all(v["match"] for v in recall_check.values()), "recall recount differs from inventory_T*.json"

n_det_dist = {ty: Counter(len(det[x]) for x in RELS if x[1] == ty) for ty in ("model", "dataset")}
n_det_dist["all"] = Counter(len(det[x]) for x in RELS)


def macro(ty, hit):
    repos = sorted({x[0] for x in RELS if x[1] == ty})
    return sum(sum(hit(x) for x in RELS if x[0] == rp and x[1] == ty) / sum(1 for x in RELS if x[0] == rp and x[1] == ty)
               for rp in repos) / len(repos), len(repos)


union = {}
for ty in ("model", "dataset"):
    m, nrep = macro(ty, lambda x: bool(det[x]))
    best = max(AIBOM, key=lambda t: macro(ty, lambda x, t=t: t in det[x])[0])
    union[ty] = {"union_macro_recall": m, "repositories": nrep,
                 "relations": sum(1 for x in RELS if x[1] == ty),
                 "relations_found_by_any": sum(1 for x in RELS if x[1] == ty and det[x]),
                 "best_single": best, "best_single_macro_recall": macro(ty, lambda x: best in det[x])[0]}


# per (relation, configuration) miss mechanism, from the outputs alone
def miss_reason(x, t):
    repo, ty, idn = x
    if (repo, t) not in complete:
        return "run did not complete"
    recs_ = EMIT_ALL[(repo, t)]
    if any(r["canonical"] and r["identity"] == idn and r["type"] != ty for r in recs_):
        return "emitted with the other relation type"
    if any(r["canonical"] and r["type"] == ty and r["identity"].lower() == idn.lower() for r in recs_):
        return "emitted with different casing"
    low = idn.lower()
    if any((r["identity"] or r.get("raw_id") or "").lower() != low and low in (r["identity"] or r.get("raw_id") or "").lower()
           for r in recs_):
        return "emitted only inside a longer or malformed string"
    tail = idn.split("/")[-1].lower()
    if any((r["identity"] or "").lower() == tail for r in recs_):
        return "emitted as the bare name without namespace"
    return "not emitted in any form"


MISS = {x: {t: miss_reason(x, t) for t in AIBOM if t not in det[x]} for x in RELS}
miss_by_tool = {t: Counter(MISS[x][t] for x in RELS if t in MISS[x]) for t in AIBOM}
miss_by_tool_type = {t: {ty: Counter(MISS[x][t] for x in RELS if t in MISS[x] and x[1] == ty) for ty in ("model", "dataset")}
                     for t in AIBOM}


# relation attributes (existing fields only, plus mechanical literal search in the frozen checkout)
def callee(call):
    m = re.match(r"\s*([A-Za-z_][\w\.]*)\s*\(", call or "")
    return m.group(1).split(".")[-1] if m else "(unparsed)"


def site_file(p):
    return p["source"]["file"].split("#")[0]


ATTR = {}
for x in RELS:
    repo, ty, idn = x
    ss = REL[x]
    ps = [PROV[(s["repo"], s["site"])] for s in ss]
    calls = [p["source"]["call"] or "" for p in ps]
    hits = find_literal(repo, idn)
    hit_exts = sorted({ext(f) for f, _ in hits})
    if any(idn in c for c in calls):
        lit = "literal written in the loading call"
    elif not hits:
        lit = "string not present literally in any in-scope file"
    elif ".py" in hit_exts:
        lit = "literal elsewhere in a .py file"
    elif ".ipynb" in hit_exts:
        lit = "literal only in notebooks (.ipynb)"
    else:
        lit = "literal only in non-Python files (" + ", ".join(hit_exts) + ")"
    kinds = {ext(site_file(p)) for p in ps}
    channels = sorted({c for s in ss for c, _ in s["routes"]})
    depths = sorted({d for s in ss for _, d in s["routes"]})
    direct = any(c in {"literal", "constant", "config"} and d in {"same_expression", "intraprocedural"} for s in ss for c, d in s["routes"])
    ATTR[x] = {
        "type": ty,
        "library": "+".join(sorted({p["ruling"].get("library") or "(none)" for p in ps})),
        "callee": "+".join(sorted({callee(c) for c in calls})),
        "site_file_kind": "+".join(sorted(kinds)),
        "literal": lit,
        "literal_hit_exts": hit_exts,
        "channels": "+".join(channels),
        "depths": "+".join(depths),
        "direct_path(H2 rule)": "direct" if direct else "deep/external or unknown",
        "sites": len(ss),
        "dataset_fields": "+".join(sorted({f for s in ss for i in s["identities"] if i["id"] == idn
                                           for f in ("split", "subset", "data_files", "revision") if i.get(f)})) or "(none)",
        "repo": repo,
    }


def breakdown(field):
    tab = defaultdict(lambda: {"relations": 0, "found_by_any": 0, "found_by_none": 0, **{t: 0 for t in AIBOM}})
    for x in RELS:
        v = ATTR[x][field]
        row = tab[v if not isinstance(v, list) else ",".join(v)]
        row["relations"] += 1
        row["found_by_any"] += bool(det[x])
        row["found_by_none"] += not det[x]
        for t in det[x]:
            row[t] += 1
    return dict(sorted(tab.items(), key=lambda kv: -kv[1]["relations"]))


BREAKDOWNS = {f: breakdown(f) for f in ("type", "literal", "site_file_kind", "library", "callee", "channels", "depths",
                                         "direct_path(H2 rule)", "dataset_fields", "repo")}

# binding-path agreement on the sites behind the 95 relations (original A/B labels, reference/site_provenance.json)
def chan_set(lbl):
    return tuple(sorted({r.get("channel") for r in (lbl or {}).get("routes") or []}))


def depth_set(lbl):
    return tuple(sorted({r.get("depth") for r in (lbl or {}).get("routes") or []}))


rel_sites = sorted({(s["repo"], s["site"]) for x in RELS for s in REL[x]})
route_agree = Counter()
for key in rel_sites:
    p = PROV[key]
    route_agree["sites"] += 1
    route_agree["A and B same channel set"] += chan_set(p["original_A"]) == chan_set(p["original_B"])
    route_agree["A and B same depth set"] += depth_set(p["original_A"]) == depth_set(p["original_B"])
    route_agree["site adjudicated"] += p["decision"] == "adjudicated"
pre = agreement["pre_adjudication"]
agreement_out = {f: {"ac1": pre["fields"][f]["ac1"], "raw": pre["fields"][f]["raw"], "n": pre["fields"][f]["n"]}
                 for f in ("eligibility_sink", "relation_type", "status", "channel", "depth", "route_pairs", "direct_deep")}
agreement_out["g3_checks"] = pre["g3_checks"]
path_recovery_flags = {t: (inventories[t]["model"]["path_recovery"], inventories[t]["model"]["h2"]) for t in AIBOM}


# ------------------------------------------------------------------ evidence helpers for examples
def parse_loc(loc):
    loc = (loc or "").strip().removeprefix("/work/target/")
    m = re.match(r"^(.*?)(?:#L|:)(\d+)(?:-\d+)?$", loc)
    return (m.group(1), int(m.group(2))) if m else (loc, None)


def line_text(repo, loc):
    f, n = parse_loc(loc)
    lines = file_lines(repo, f) if f else None
    if lines is None or n is None or not 1 <= n <= len(lines):
        return None
    return lines[n - 1].strip()[:160]


def evidence_for(k):
    """(evidence, source) for one record: audit evidence, else the tool's own reported location, else a literal search."""
    repo, tool, ty, s = k
    d = dmap.get((repo, ty, s))
    if d and d["evidence"]:
        return d["evidence"].split(";")[0].strip(), "audit evidence"
    locs = [loc for info in RAWINFO.get(k, []) for loc in info.get("loc", []) if loc]
    if locs:
        return parse_loc(locs[0])[0] + (f":{parse_loc(locs[0])[1]}" if parse_loc(locs[0])[1] else ""), "location reported by the tool"
    hits = find_literal(repo, s)
    if hits:
        return f"{hits[0][0]}:{hits[0][1]}", "first literal occurrence in the frozen checkout (mechanical search)"
    return "", "none"


# ------------------------------------------------------------------ Part B examples (chosen for one-line readability; asserted)
EXAMPLES = {
    "C1": [(codes["trusera-ai-bom_deep.json"], "jax-explorer__ComfyUI-DreamO", "model", "HuggingFace (import: diffusers)"),
           (codes["hts-aibom_default.json"], "LOG-postech__Sassha", "dataset", "Hugging Face dataset load"),
           (codes["cdxgen_aibom.json"], "fitzpchao__RSEvalKit", "model", "pkg:huggingface/openai/clip-vit-base-patch32%29")],
    "C2": [(codes["operational-aibom_default.json"], "declare-lab__HyperTTS", "model", "o3"),
           (codes["cdxgen_aibom.json"], "SonyResearch__Woosh", "model", "str"),
           (codes["airom_pinned-rules.json"], "dhyaneesh__awesome-jax-flax-llms", "dataset", "temperature"),
           (codes["deltacodec-aibom-cli_default.json"], "LOG-postech__Sassha", "model", "train.py")],
    "C3": [(T01, "mage-ai__mage-ai", "model", "PWD/etc"),
           (codes["cdxgen_aibom.json"], "DeepWok__mase", "model", "bert-base-cased/resolve"),
           (T01, "Anikethh__IRIS-Interactive-Research-Ideation-System", "model", "gemini/gemini-2.0-flash-lite")],
    "C4": [(codes["cdxgen_aibom.json"], "AMAP-ML__Tree-GRPO", "model", "PeterJinGo/wiki-18-corpus"),
           (codes["cdxgen_aibom.json"], "moona3k__mlx-qwen3-asr", "model", "distil-whisper/earnings22"),
           (codes["airom_pinned-rules.json"], "LiewFeng__TeaCache", "model", "black-forest-labs/flux.1-dev")],
    "C5": [(codes["cdxgen_aibom.json"], "AMAP-ML__Tree-GRPO", "model", "google/gemma-2-2b-it"),
           (codes["cdxgen_aibom.json"], "jax-explorer__ComfyUI-DreamO", "model", "ZhengPeng7/BiRefNet"),
           (T01, "fitzpchao__RSEvalKit", "model", "openai/clip-vit-base-patch32")],
    "C6": [(codes["cdxgen_aibom.json"], "h9-tec__KV-planner", "model", "meta-llama/Llama-3-8b-hf"),
           (codes["cdxgen_aibom.json"], "DeepWok__mase", "model", "cl-tohoku/bert-base-japanese"),
           (T01, "uclaml__SPPO", "model", "alignment-handbook/zephyr-7b-sft-full")],
}
example_rows = {}
for cid, lst in EXAMPLES.items():
    rows = []
    for tool, repo, ty, s in lst:
        k = (repo, tool, ty, s)
        assert k in recs, k
        d, tg, how = LAB[k]
        assert TAG2CAUSE[f"{d}:{tg}"] == cid, (k, d, tg)
        ev, evsrc = evidence_for(k)
        dd = dmap.get((repo, ty, s))
        rows.append({"configurations": [LABEL[t] for t in ALL_TOOLS if (repo, t, ty, s) in recs], "repository": repo,
                     "emitted": s, "type": ty, "decision": d, "reason_tag": tg, "decided_by": how,
                     "evidence": ev, "evidence_source": evsrc, "evidence_line": line_text(repo, ev),
                     "note": dd["note"] if dd else "(class a: decided by rule, no auditor note)",
                     "tool_property": prop_value(tool, RAWINFO[k]), "sha": recs[k]["sha"]})
    example_rows[cid] = rows

# ------------------------------------------------------------------ Part C: five concrete missed identities
MISSED_EXAMPLES = [("slp-rl__sc-phase", "model", "speechbrain/asr-crdnn-rnnlm-librispeech"),
                   ("picovoice__speech-to-text-benchmark", "dataset", "google/fleurs"),
                   ("jax-explorer__ComfyUI-DreamO", "model", "black-forest-labs/FLUX.1-dev"),
                   ("DeepWok__mase", "model", "facebook/wav2vec2-large"),
                   ("facebookresearch__cmr", "model", "facebook/bart-base")]
missed_rows = []
for x in MISSED_EXAMPLES:
    assert x in REL and not det[x], x
    ss = []
    for s in REL[x]:
        p = PROV[(s["repo"], s["site"])]
        ss.append({"file": p["source"]["file"], "start_line": p["source"]["start_line"], "end_line": p["source"]["end_line"],
                   "call": p["source"]["call"], "routes(adjudicated, low agreement)": s["routes"], "library": p["ruling"].get("library")})
    missed_rows.append({"repository": x[0], "type": x[1], "identity": x[2], "sha": REL[x][0]["sha"], "sites": ss,
                        "literal": ATTR[x]["literal"], "miss_reason_by_configuration": {LABEL[t]: MISS[x][t] for t in AIBOM}})

# ------------------------------------------------------------------ Part D: motivating-example candidates (ranked)
CANDIDATES = [
    {"repo": "jax-explorer__ComfyUI-DreamO",
     "excerpt": [("nodes/comfy_nodes.py", 47, 50), ("nodes/comfy_nodes.py", 95, 98), ("nodes/comfy_nodes.py", 257, 262)],
     "point": "One file holds all three cases: a Hub id written in the call (found by some configurations, missed by others), "
              "the same kind of id one assignment away (missed by every configuration), and a path supplied by the node's user "
              "(undetermined)."},
    {"repo": "LOG-postech__Sassha",
     "excerpt": [("finetuning/finetune.py", 100, 105), ("finetuning/finetune.py", 262, 264), ("finetuning/finetune.py", 303, 305)],
     "point": "One function loads a dataset by a literal Hub id and a model by a required command-line argument; only two "
              "configurations report the dataset, and hts-aibom flags the very line but records only its rule name."},
    {"repo": "SonyResearch__Woosh",
     "excerpt": [("woosh/utils/video.py", 13, 18), ("woosh/module/audioretrieval_module.py", 93, 95), ("woosh/module/audioretrieval_module.py", 103, 105)],
     "point": "A literal Hub id passed positionally to hf_hub_download is reported by one configuration only; the text-encoder "
              "loads are undetermined, once because the names are legacy aliases (roberta-base, roberta-large) and once because "
              "a configuration supplies the name."},
    {"repo": "Sandrro__sloyka",
     "excerpt": [("sloyka/src/risks/event_detector.py", 233, 233), ("sloyka/src/semantic_graph/semantic_graph_builder.py", 58, 65)],
     "point": "A literal model id at a pipeline call is reported by three configurations; a replaceable parameter default "
              "(DeepPavlov/rubert-base-cased) is undetermined in the reference inventory and is reported by none."},
]


def licence(repo):
    out = []
    for f, lines in files(repo):
        if "/" not in f and f.upper().startswith(("LICENSE", "LICENCE", "COPYING")):
            first = next((ln.strip() for ln in lines if ln.strip()), "")
            out.append({"file": f, "first_line": first[:100]})
    return out


cand_rows = []
for c in CANDIDATES:
    repo = c["repo"]
    sha = checkout_sha(repo)
    assert all(s["sha"] == sha for s in sites if s["repo"] == repo)
    excerpt = []
    for f, a, b in c["excerpt"]:
        lines = file_lines(repo, f)
        assert lines is not None and b <= len(lines), (repo, f)
        excerpt.append({"file": f, "start": a, "end": b, "lines": [lines[i - 1] for i in range(a, b + 1)]})
    assert sum(e["end"] - e["start"] + 1 for e in excerpt) <= 15, repo
    in_excerpt = []
    for s in sites:
        if s["repo"] != repo:
            continue
        p = PROV[(repo, s["site"])]["source"]
        f = p["file"].split("#")[0]
        if any(f == e["file"] and not (p["end_line"] < e["start"] or p["start_line"] > e["end"]) for e in excerpt):
            in_excerpt.append({
                "site": f"{p['file']}:{p['start_line']}", "call": p["call"], "type": s["type"], "eligible": s["eligible"],
                "determined": s["determined"], "reason": s["reason"],
                "identities": [{"id": iid, "found_by": [LABEL[t] for t in det.get((repo, s["type"], iid), [])],
                                "missed_by": {LABEL[t]: MISS[(repo, s["type"], iid)][t] for t in AIBOM
                                              if t in MISS.get((repo, s["type"], iid), {})}}
                               for iid in sorted({i["id"] for i in s["identities"]})]})
    emitted = {}
    for t in AIBOM:
        ks = sorted(k for k in recs if k[0] == repo and k[1] == t)
        emitted[LABEL[t]] = [{"emitted": k[3], "type": k[2], "label": f"{LAB[k][0]}:{LAB[k][1]}"} for k in ks]
    cand_rows.append({"repository": repo, "sha": sha, "licence": licence(repo), "point": c["point"], "excerpt": excerpt,
                      "reference_sites_in_excerpt": in_excerpt,
                      "all_reference_relations": [{"type": x[1], "identity": x[2], "found_by": [LABEL[t] for t in det[x]]}
                                                  for x in RELS if x[0] == repo],
                      "undetermined_sites_in_repository": dict(Counter((s["reason"] or "").split(":")[0] for s in sites
                                                                       if s["repo"] == repo and s["eligible"] and not s["determined"])),
                      "emitted_by_configuration": emitted})

# ------------------------------------------------------------------ claims in the paper checked against the data
rule_decided = sum(1 for k in recs if k[1] in PAPER_TOOLS and LAB[k][2].startswith("rule"))
llm_decided = sum(1 for k in recs if k[1] in PAPER_TOOLS and LAB[k][2].startswith("LLM"))
nohub_share = {t: (tag_tool[t]["invalid:malformed"] + tag_tool[t]["invalid:malformed_or_noncanonical"]) / dec_tool[t]["invalid"]
               for t in AIBOM if t != T01}
elig = [s for s in sites if s["eligible"]]
U_c = {}
for ch in sorted({c for s in elig for c, _ in s["routes"]}):
    sc = [s for s in elig if ch in {c for c, _ in s["routes"]}]
    U_c[ch] = {"undetermined": sum(not s["determined"] for s in sc), "sites": len(sc),
               "share": sum(not s["determined"] for s in sc) / len(sc)}
und_prefix = Counter(re.split(r"[:;]", s["reason"] or "")[0].strip().lower() for s in elig if not s["determined"])
ds_by_callee = {}
for x in RELS:
    if x[1] != "dataset":
        continue
    row = ds_by_callee.setdefault(ATTR[x]["callee"], {"relations": 0, "found_by_any": 0, "configs_finding": Counter(),
                                                        "miss_reasons": Counter()})
    row["relations"] += 1
    row["found_by_any"] += bool(det[x])
    row["configs_finding"].update(LABEL[t] for t in det[x])
    row["miss_reasons"].update(MISS[x].values())
CLAIM31 = "threats.tex: 31 confirmed outside the reference, 26 at undetermined sites"
claims = {
    "design.tex 'Two rules decide most records'": {
        "records_in_paper_table": paper_total, "decided_by_rules_a_b_alias": rule_decided, "decided_by_llm_auditor": llm_decided,
        "rule_share": rule_decided / paper_total,
        "rule_share_excluding_aibomgen": sum(1 for k in recs if k[1] in PAPER_TOOLS and k[1] != T01 and LAB[k][2].startswith("rule"))
        / sum(1 for k in recs if k[1] in PAPER_TOOLS and k[1] != T01)},
    "results.tex T01-only census 8,129 / 76 / 15": {d: summary["t01_only"]["census"][d]["count"] for d in ("invalid", "unsubstantiated", "confirmed")},
    CLAIM31: summary["confirmed_not_in_reference_counts"],
    "results.tex '--deep leaves recall unchanged'": {"same_detected_relations": all((T14 in det[x]) == (T15 in det[x]) for x in RELS),
                                                       **deep_extra},
    "results.tex 'almost all invalid lack Hub form' (8 configs)": {LABEL[t]: v for t, v in nohub_share.items()},
    "results.tex U_c by origin channel uses the channel field": {"channel_ac1": agreement_out["channel"]["ac1"],
                                                                 "g3_channel_pass": pre["g3_checks"]["channel"], "U_c": U_c},
    "results.tex RQ1 527 external (60%) and 155 legacy alias (18%)": {
        "eligible": len(elig), "missing external value/config": und_prefix["missing external value/config"],
        "ambiguous alias (incl. alias/type)": und_prefix["ambiguous alias"] + und_prefix["ambiguous alias/type"]},
    "results.tex 'Of the 801 runs, 799 completed'": {"runs": sum(1 for r in runs if r["tool"] in AIBOM),
                                                    "complete": sum(1 for r in runs if r["tool"] in AIBOM and r["status"] == "complete")},
}

# ------------------------------------------------------------------ JSON
OUT = {
    "generated_by": "paper/tosem/scripts/make_case_analysis.py", "analysis_dir": A_REL,
    "partA": {
        "counts": {"outputs_records": len(outputs), "sites": len(sites), "eligible_sites": sum(s["eligible"] for s in sites),
                   "determined_sites": sum(s["determined"] for s in sites), "runs": len(runs),
                   "runs_by_status": dict(Counter(r["status"] for r in runs)), "audit_decision_rows(keys)": len(decisions),
                   "audit_decision_rows_by_part": dict(Counter(d["part"] for d in decisions)), "bundle_audit_rows": len(bundle_audit),
                   "site_provenance_rows": len(prov), "presplit_residual_records": len(presplit["records"]),
                   "reference_relations": len(RELS), "relations_by_type": dict(Counter(x[1] for x in RELS)),
                   "repositories": len(repos89), "snapshot_repositories_found": sum(run_dir(r).is_dir() for r in repos89)},
        "reason_tags_records": {tag: sum(tag_tool[t][tag] for t in ALL_TOOLS) for tag in ALL_TAGS},
        "reason_tags_records_paper_tools": {tag: sum(tag_tool[t][tag] for t in PAPER_TOOLS) for tag in ALL_TAGS},
        "reason_tags_judged_keys": dict(Counter(f"{d['decision']}:{d['reason_tag']}" for d in decisions)),
    },
    "partB": {"reconciliation_with_audit_tex": {LABEL[t]: v for t, v in recon.items()}, "reconciliation_exact": RECON_OK,
              "bundle_audit_crosscheck": dict(bundle_cmp), "judged_keys_by_number_of_emitting_tools": dict(keys_by_ntools),
              "residual_records": residual_records, "decision_by_tool": {LABEL[t]: dict(dec_tool[t]) for t in ALL_TOOLS},
              "tag_by_tool": {LABEL[t]: dict(tag_tool[t]) for t in ALL_TOOLS},
              "causes": [{"id": cid, "name": name, "tags": tags} for cid, name, tags in CAUSES], "not_causes": NOT_CAUSES,
              "cause_by_tool": {LABEL[t]: dict(cause_tool[t]) for t in ALL_TOOLS}, "examples": example_rows,
              "raw_join": dict(raw_join), "tool_property_by_decision": {LABEL[t]: {"property": PROP_NAME[t], "table": v} for t, v in prop_by_tool.items()},
              "top_class_a_strings": {LABEL[t]: v for t, v in top_a.items()}, "type_and_form_by_tool": {LABEL[t]: dict(v) for t, v in type_canon.items()},
              "aibomgen_residual_records_by_where_the_string_occurs": {k: dict(v) for k, v in t01_hitkind_dec.items()},
              "aibomgen_records_from_markdown_inline_only": dict(t01_markdown_only),
              "trusera_deep_vs_default": deep_extra, "hts_aibom_huggingface_rules": hts_hf_out},
    "partC": {"recall_reproduced": recall_check, "detected_by_n_aibom_configs": {k: dict(v) for k, v in n_det_dist.items()},
              "union": union, "dataset_relations_by_callee": ds_by_callee, "miss_reason_by_tool": {LABEL[t]: dict(v) for t, v in miss_by_tool.items()},
              "miss_reason_by_tool_and_type": {LABEL[t]: {ty: dict(c) for ty, c in v.items()} for t, v in miss_by_tool_type.items()},
              "breakdowns": {f: {v: {**{k2: row[k2] for k2 in ("relations", "found_by_any", "found_by_none")},
                                     **{LABEL[t]: row[t] for t in AIBOM}} for v, row in tab.items()} for f, tab in BREAKDOWNS.items()},
              "relations": [{"repository": x[0], "type": x[1], "identity": x[2], "found_by": [LABEL[t] for t in det[x]],
                             "found_by_controls": [LABEL[t] for t in det_ctrl[x]], **{k: v for k, v in ATTR[x].items() if k not in ("repo", "type")}}
                            for x in RELS],
              "agreement": agreement_out, "route_agreement_on_relation_sites": dict(route_agree),
              "path_recovery_and_h2_in_inventory_outputs": {LABEL[t]: v for t, v in path_recovery_flags.items()},
              "missed_examples": missed_rows},
    "partD": cand_rows,
    "claims_checked": claims,
}

# ------------------------------------------------------------------ Markdown report
def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "n/a"


def tbl(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in r) + " |" for r in rows]
    return out


def code(s):
    return "`" + str(s).replace("`", "'") + "`"


M = []
w = M.append
w("# Failure analysis of the AIBOM study data (RQ2 misses, RQ3 output audit, motivating examples)")
w("")
w(f"Generated by `paper/tosem/scripts/make_case_analysis.py` from `{A_REL}` (read-only), the raw generator outputs in "
  f"`{rel(RAW)}` and the frozen source checkouts of the 89 repositories. Every number below is computed by that script; "
  "the machine-readable copy is `architecture-review/failure-analysis.json`. Configuration names follow "
  "`paper/tosem/scripts/make_results_floats.py` (codes from `experiments/EXP-2026-005/pipeline/tool_codes.json`).")
w("")
w("## Part A. Data map")
w("")
cnt = OUT["partA"]["counts"]
w(f"Paths relative to `{A_REL}` unless stated. All joins are on the repository label (`repo`, e.g. `owner__name`) and its pinned `sha`.")
w("")
for line in tbl(["File", "One row is", "Key fields", "Rows", "Joins"], [
    ["bundle/outputs.json", "one unique emitted record per (repo, tool, type, identity or raw string)",
     "repo, sha, tool (T01..T15), type (model/dataset), identity (null if malformed), raw_id (malformed only), canonical, revision",
     cnt["outputs_records"], "tool -> tool_codes.json; (repo,type,identity) -> audit_decisions.jsonl key; (repo,type,identity) -> sites identities"],
    ["bundle/sites.json", "one loading site of the reference inventory",
     "repo, sha, site (opaque id), type (model/dataset/unknown), eligible, determined, identities[{id, split, subset, data_files, revision}], reason, routes[[channel, depth]], unresolved",
     f"{cnt['sites']} ({cnt['eligible_sites']} eligible, {cnt['determined_sites']} determined)", "(repo, site) -> reference/site_provenance.json"],
    ["reference/site_provenance.json", "the provenance of one site: verbatim call, file and lines, both annotators' labels, adjudicated ruling",
     "source{file,start_line,end_line,call}, original_A, original_B, ruling{library, relation_type, routes, evidence}, decision (agreed/adjudicated)",
     cnt["site_provenance_rows"], "(repo, site) -> bundle/sites.json"],
    ["bundle/runs.json", "one tool run on one repository", "repo, sha, tool, status", f"{cnt['runs']} {cnt['runs_by_status']}", "(repo, tool) -> outputs"],
    ["audit_decisions.jsonl", "one LLM-audit decision per residual KEY (repo, type, identity), shared by every tool that emitted it",
     "idx, part (census / t01_sample / t01_rest), repo, type, identity, decision, reason_tag, evidence (file:line), note",
     f"{cnt['audit_decision_rows(keys)']} {cnt['audit_decision_rows_by_part']}", "(repo,type,identity) -> outputs records not decided by rule (a) or (b)"],
    ["bundle/audit.json", "one audit row per emitted record, locked before the 2026-12-04 full pass",
     "repo, tool, type, identity/raw_id, decision, reason, evidence; T01-only keys outside the sample read 'not sampled'",
     cnt["bundle_audit_rows"], "same key as outputs.json (1:1)"],
    ["audit_presplit.json", "one residual record (needs source inspection) with its literal hits in the checkout; plus scope = checkout path per repo",
     "records[{repo, tool, type, identity, class, hits[{file,line,text}]}], scope{repo: run dir}", cnt["presplit_residual_records"],
     "(repo, tool, type, identity) -> outputs"],
    ["audit_summary.json / audit_sizing.json", "per-tool aggregates of the audit (a/b/c split, combined decisions)", "per_tool, t01_only, confirmed_residual", "per tool", "cross-checked below"],
    ["analysis/inventory_T*.json", "per-configuration scoring output", "result.<type>.c1 (binding shares), .c2.s1 (recall numerator/denominator), path_recovery, h2", "15 files",
     "recall recomputed below from outputs+sites+runs and matched exactly"],
    ["agreement.json", "pre-adjudication agreement A vs B", "pre_adjudication.fields.<field>.ac1, g3_checks", "1", "-"],
    [f"{rel(RAW)}/<recipe>/<repo>/out", "raw tool output of one cell (CycloneDX / SPDX JSON)", "components with name, purl, evidence.occurrences, tool properties",
     f"{OUT['partB']['raw_join']['raw keys']} adapter keys", f"re-adapted with adapt.py rules; {OUT['partB']['raw_join']['records joined to a raw component']} of {len(outputs)} records joined"],
    ["source checkouts", "frozen tree of one repository", "checkout.json files + source/", f"{cnt['snapshot_repositories_found']} of 89 found",
     "audit_presplit.json scope, or experiments/EXP-2026-005/annotation/.deployment/.../runs/<repo>/discovery/A/<id>"],
]):
    w(line)
w("")
w("**Audit decision classes** (design.tex, Output audit paragraph and Algorithm 2; design.md:170; audit_full_2026-12-04/brief.md; "
  "computed exactly as in make_results_floats.py):")
w("")
w("- *Legacy alias* (listed separately, neither confirmed nor invalid): a non-canonical unnamespaced record whose string is a whole token "
  "of the reason of an eligible undetermined 'ambiguous alias' site in the same repository.")
w("- *Invalid by rule (a)*: the record is malformed (no identity string; tag `malformed`) or non-canonical, i.e. not `namespace/name` "
  "(tag `malformed_or_noncanonical`). The paper's column 'No Hub form' is exactly these two tags.")
w("- *Confirmed by rule (b)*: the canonical typed identity equals an eligible determined identity of the same repository and type "
  "(tag `matches_locked_reference`).")
w("- Every other record is decided by the LLM auditor per key: *confirmed* (`code_load`, `config_to_loader`) = in-scope code evidence "
  "that the string reaches a Hub loading call; *invalid* (`non_hub_string`, `wrong_type`, `other` = altered spelling such as lowercase) "
  "= not an identity or demonstrably the wrong type; *unsubstantiated* (`doc_or_comment_only`, `agent_instruction_only`, `other`, "
  "`dynamic_or_absent`) = plausible identity without such support. No `unresolved` decision remains.")
w("")
w("Every reason tag with its total (records = emitted records of all 15 codes; paper tools = the 14 configurations in Table audit; keys = rows of audit_decisions.jsonl):")
w("")
for line in tbl(["decision:reason_tag", "records (15 codes)", "records (14 paper configs)", "judged keys"],
                [[t, OUT["partA"]["reason_tags_records"][t], OUT["partA"]["reason_tags_records_paper_tools"][t],
                  OUT["partA"]["reason_tags_judged_keys"].get(t, "-")] for t in ALL_TAGS]):
    w(line)
w("")
w(f"Totals: {len(outputs):,} records for 15 codes, {paper_total:,} for the 14 paper configurations (the 54 records of the "
  "supplementary akumar-aibom run are not in the paper's table).")
w("")

# ---- Part B
w("## Part B. Why generators emit invalid or unsubstantiated records (RQ3)")
w("")
w("### B1. Reconciliation with paper/tosem/tables/audit.tex")
w("")
w(f"Result: **{'exact match on every cell' if RECON_OK else 'MISMATCH'}** (columns Emitted, Confirmed, Unsubstantiated, Invalid, No Hub form, Legacy alias).")
w("")
for line in tbl(["Configuration", "computed", "audit.tex", "match"],
                [[LABEL[t], recon[t]["computed"], recon[t]["audit_tex"], recon[t]["match"]] for t in PAPER_TOOLS]):
    w(line)
w("")
w(f"How the join works. Rules (a), (a') and (b) label records directly. The LLM decisions are keyed by (repo, type, identity) "
  f"without the tool, so one decision is applied to every tool that emitted the same key: {residual_records:,} residual records map "
  f"to {len(decisions):,} keys ({', '.join(f'{n} tool(s): {c:,} keys' for n, c in sorted(keys_by_ntools.items()))}). "
  f"The output key of bundle/outputs.json uses `raw_id` in place of a null identity; those records are all rule (a) and never need a "
  f"decision. Against bundle/audit.json (locked before the full pass): {', '.join(f'{k}: {v:,}' for k, v in bundle_cmp.items())}. "
  "So the only differences are the 7,820 keys the full pass decided and the 69 legacy aliases, which bundle/audit.json calls 'unresolved'. "
  "audit_summary.json counts the 69 legacy aliases inside 'invalid'; the paper's table lists them separately (paper_numbers.md flags this).")
w("")
w("### B2. Emitted records by decision and reason tag, per configuration")
w("")
hdr = ["Configuration", "Emitted"] + ALL_TAGS
rows_ = [[LABEL[t], dec_tool[t].total()] + [tag_tool[t][g] for g in ALL_TAGS] for t in AIBOM + CONTROLS + [codes[SUPPLEMENTARY[0]]]]
rows_.append(["All 14 paper configurations", paper_total] + [sum(tag_tool[t][g] for t in PAPER_TOOLS) for g in ALL_TAGS])
for line in tbl(hdr, rows_):
    w(line)
w("")
w("### B3. Cause taxonomy (pure regrouping of existing reason tags)")
w("")
for line in tbl(["Cause", "Name", "decision:reason_tag mapped to it"], [[c, n, ", ".join(tg)] for c, n, tg in CAUSES] +
                [["-", v, k] for k, v in NOT_CAUSES.items()]):
    w(line)
w("")
w("Records per cause and configuration (count, share of the configuration's emitted records):")
w("")
CIDS = [c for c, _, _ in CAUSES]
hdr = ["Configuration", "Emitted"] + CIDS + ["confirmed", "legacy alias"]
rows_ = []
for t in AIBOM + CONTROLS[:1]:
    e = dec_tool[t].total()
    rows_.append([LABEL[t], e] + [f"{cause_tool[t][c]} ({pct(cause_tool[t][c], e)})" for c in CIDS] +
                 [f"{cause_tool[t]['confirmed']} ({pct(cause_tool[t]['confirmed'], e)})",
                  f"{cause_tool[t]['legacy alias (listed separately)']}"])
tot = Counter()
for t in PAPER_TOOLS:
    tot.update(cause_tool[t])
rows_.append(["All 14 paper configurations", paper_total] + [f"{tot[c]} ({pct(tot[c], paper_total)})" for c in CIDS] +
             [f"{tot['confirmed']} ({pct(tot['confirmed'], paper_total)})", tot["legacy alias (listed separately)"]])
nt01 = paper_total - dec_tool[T01].total()
tot2 = Counter()
for t in PAPER_TOOLS:
    if t != T01:
        tot2.update(cause_tool[t])
rows_.append(["13 paper configurations without aibomgen-cli", nt01] + [f"{tot2[c]} ({pct(tot2[c], nt01)})" for c in CIDS] +
             [f"{tot2['confirmed']} ({pct(tot2['confirmed'], nt01)})", tot2["legacy alias (listed separately)"]])
for line in tbl(hdr, rows_):
    w(line)
w("")
w("Where each cause concentrates (share of the cause's records over the 14 paper configurations):")
w("")
conc = {}
for c in CIDS:
    tt = sorted(((cause_tool[t][c], t) for t in PAPER_TOOLS if cause_tool[t][c]), reverse=True)
    conc[c] = [(LABEL[t], n, n / tot[c]) for n, t in tt]
    w(f"- **{c}** ({tot[c]:,} records): " + "; ".join(f"{lab} {n:,} ({100 * s:.0f}%)" for lab, n, s in conc[c][:4]))
OUT["partB"]["cause_concentration"] = conc
w("")
w("### B4. Examples per cause (verbatim; evidence line read from the frozen checkout)")
w("")
for c, n, _ in CAUSES:
    w(f"**{c}. {n}**")
    w("")
    for r in example_rows[c]:
        w(f"- {', '.join(r['configurations'])} | {code(r['repository'])} | emitted {r['type']} {code(r['emitted'])} | "
          f"{r['decision']}:{r['reason_tag']} | evidence {code(r['evidence'])} ({r['evidence_source']})"
          + (f": {code(r['evidence_line'])}" if r['evidence_line'] else "") + f" | note: {r['note']}"
          + (f" | tool property: {', '.join(r['tool_property'])}" if r['tool_property'] else ""))
    w("")
w("### B5. Mechanism evidence from the generators' own output")
w("")
w("Each raw component was re-adapted with the frozen adapter rules (adapt.py) and joined back to its record "
  f"({OUT['partB']['raw_join']['records joined to a raw component']:,} of {len(outputs):,} joined). The table gives, per configuration, "
  "the property the tool itself writes to say what kind of finding a component is, cross-tabulated with the audit decision. "
  "Values are read verbatim; a record can carry several values.")
w("")
for t, v in prop_by_tool.items():
    w(f"*{LABEL[t]}* ({PROP_NAME[t]}): " + "; ".join(f"{code(k)} {dict(c)}" for k, c in list(v.items())[:8]))
    w("")
w("Most frequent rule-(a) strings per configuration (verbatim, count):")
w("")
for t, v in top_a.items():
    if v:
        w(f"- {LABEL[t]}: " + ", ".join(f"{code(s)} {n}" for s, n in v))
w("")
w("Type and form of every configuration's records (from bundle/outputs.json):")
w("")
for t in AIBOM + CONTROLS[:1]:
    w(f"- {LABEL[t]}: {dict(type_canon[t])}")
w("")
hk = t01_hitkind_dec
w(f"aibomgen-cli: where its {sum(t01_hitkind.values()):,} residual strings occur in the checkout (audit_presplit.json literal hits): "
  + "; ".join(f"{k} {sum(v.values()):,} ({dict(v)})" for k, v in sorted(hk.items(), key=lambda x: -sum(x[1].values())))
  + f". Records whose only aibomgen.evidence detector is `markdown_inline`: {dict(t01_markdown_only)}.")
w("")
w(f"trusera-ai-bom `--deep` vs default: {deep_extra['deep_only_records']} records only in `--deep`, "
  f"{deep_extra['default_only_records']} only in default; the extra records are {deep_extra['deep_only_by_decision']} and come from "
  f"trusera:source/usage_type {deep_extra['deep_only_by_source']}.")
w("")
w("hts-aibom Hugging Face rules: " + "; ".join(
    f"{code(k)} fires in {v['records']} records over {v['repositories']} repositories ({v['repositories_with_a_reference_dataset_identity']} of "
    f"them hold a determined reference dataset identity) and the record carries only {code(list(v['emitted_strings'])[0])}"
    for k, v in hts_hf_out.items()) + ". The tool locates Hub dataset loads but writes its rule label, not the identity, so it can never match.")
w("")
w("Reading of B (what the data supports):")
w("")
w(f"- Rule-(a) records, i.e. strings without Hub form (C1+C2), are {tot['C1'] + tot['C2']:,} of {paper_total:,} records overall "
  f"({pct(tot['C1'] + tot['C2'], paper_total)}) but {tot2['C1'] + tot2['C2']:,} of {nt01:,} ({pct(tot2['C1'] + tot2['C2'], nt01)}) "
  "outside aibomgen-cli. They are what each tool's own detector category emits: library and provider names (trusera, `HuggingFace "
  "Transformers`, `transformers`), finding descriptions (hts-aibom, `BigQuery table reference`), hosted-API model names "
  "(operational-aibom, `gpt-4o`), Python identifiers and type annotations (cdxgen, `str`, `nn.Module`), hyper-parameter keys "
  "(airom, `temperature`), training-script and corpus names (deltacodec, `train.py`, `Wikipedia`). This reading is of the verbatim "
  "top strings and tool properties above, not a new label.")
w(f"- C3 is almost entirely aibomgen-cli ({conc['C3'][0][1]:,} of {tot['C3']:,}). Its `markdown_inline` detector produces "
  f"{sum(t01_markdown_only.values()):,} records with no other detector, of which {t01_markdown_only['invalid']:,} are invalid, and "
  f"{sum(hk['only in documentation/text files'].values()):,} of its residual strings occur only in documentation or text files.")
w(f"- C4 (wrong type or spelling, {tot['C4']} records) is small; wrong_type sits with aibomgen-cli and cdxgen (Hub datasets/Spaces "
  "emitted as models), the lowercase variants only with airom (tag `other`).")
w(f"- Unsubstantiated records (C5+C6, {tot['C5'] + tot['C6']} records) concentrate in cdxgen (both modes) and aibomgen-cli: names in "
  "comments, docstrings, model catalogues or archive maps, and recipe values whose consumer script is absent.")
w("")

# ---- Part C
w("## Part C. Why generators miss identities (RQ2)")
w("")
w(f"Population: the {len(RELS)} determined reference relations (repo, type, identity) behind recall, "
  f"{OUT['partA']['counts']['relations_by_type']}. A relation is found by a configuration if a completed run emitted the same canonical "
  "identity with the same type (score_inventory.py:outputs/recovered). This recount reproduces the S1 recall numerator of every "
  f"configuration and type in analysis/inventory_T*.json exactly ({sum(v['match'] for v in recall_check.values())} of {len(recall_check)} cells).")
w("")
w("### C1. How many of the 9 AIBOM configurations find each relation")
w("")
ks = sorted(set(n_det_dist["all"]) | set(range(10)))
for line in tbl(["found by n configs"] + [str(k) for k in ks] + ["total"],
                [[ty] + [n_det_dist[ty].get(k, 0) for k in ks] + [sum(n_det_dist[ty].values())] for ty in ("model", "dataset", "all")]):
    w(line)
w("")
for ty in ("model", "dataset"):
    u = union[ty]
    w(f"- {ty}: union of the 9 configurations finds {u['relations_found_by_any']} of {u['relations']} relations; union macro recall "
      f"{u['union_macro_recall']:.3f} over {u['repositories']} repositories, against {u['best_single_macro_recall']:.3f} for the best single "
      f"configuration ({LABEL[u['best_single']]}).")
w(f"- No relation is found by all nine; the maximum is {max(n_det_dist['all'])}. The five SBOM controls find "
  f"{sum(1 for x in RELS if det_ctrl[x])} relations.")
w("")
w("### C2. Miss mechanism per configuration (from the outputs only)")
w("")
w("For every relation a configuration misses: run did not complete; the identity was emitted with the other relation type; with "
  "different casing; only inside a longer or malformed string; as the bare name without namespace; or not emitted in any form.")
w("")
reasons = sorted({r for t in AIBOM for r in miss_by_tool[t]})
for line in tbl(["Configuration", "misses"] + reasons,
                [[LABEL[t], miss_by_tool[t].total()] + [miss_by_tool[t][r] for r in reasons] for t in AIBOM]):
    w(line)
w("")
w("Type coverage that makes misses certain (bundle/outputs.json): " + "; ".join(
    f"{LABEL[t]} emits {type_canon[t]['dataset/canonical']} canonical dataset records" for t in AIBOM) + ".")
w("")
w("### C3. Misses broken down by recorded attributes")
w("")
w("Reliability of each attribute:")
w("")
w("- **Reliable (mechanical or gated fields).** `type` (relation type, AC1 0.97, gate passed); `literal` (whether the identity string "
  "is written in the verbatim call text of one of its sites, elsewhere in a .py file, only in notebooks or other files, or nowhere; "
  "computed here by string search in the frozen checkout, independent of any annotator label); `site_file_kind` (extension of the "
  "site's file); `callee` (parsed from the verbatim call text); `dataset_fields` (split/subset/data_files/revision recorded with the identity).")
w("- **Recorded but not agreement-tested on its own.** `library` (the adjudicated ruling's library field; it is part of the site label, "
  "but agreement.json has no AC1 for it).")
w("- **Disowned by the paper's own gate.** `channels`, `depths` and the H2 `direct` grouping come from the binding-path labels. "
  f"Pre-adjudication AC1 was {agreement_out['channel']['ac1']:.3f} for origin channel, {agreement_out['depth']['ac1']:.3f} for flow depth, "
  f"{agreement_out['route_pairs']['ac1']:.3f} for the (channel, depth) pairs and {agreement_out['direct_deep']['ac1']:.3f} for direct vs "
  f"deep (agreement.json, n={agreement_out['channel']['n']} sites). G3' (design.md:131) requires AC1 >= 0.80 separately for channel and "
  "depth for every reported binding contrast and says to drop H2 if a binding field fails; g3_checks records channel=False, depth=False, "
  "and every analysis/inventory_T*.json carries `path_recovery: {unsupported: true}` and `h2: {unsupported: true}` "
  "(score_inventory.py:282-283, gated on binding_pass). On the "
  f"{route_agree['sites']} sites behind the {len(RELS)} relations, A and B wrote the same channel set at {route_agree['A and B same channel set']} "
  f"and the same depth set at {route_agree['A and B same depth set']}; {route_agree['site adjudicated']} of these sites went to adjudication. "
  "These rows are shown for completeness only and must not carry a claim.")
w("")
for f in ("literal", "type", "site_file_kind", "callee", "library", "dataset_fields", "channels", "direct_path(H2 rule)"):
    flag = " (DISOWNED binding field, do not use)" if f in ("channels", "direct_path(H2 rule)") else ""
    w(f"**{f}**{flag}")
    w("")
    for line in tbl([f, "relations", "found by any", "found by none"] + [LABEL[t] for t in AIBOM],
                    [[v, r["relations"], r["found_by_any"], r["found_by_none"]] + [r[t] for t in AIBOM] for v, r in BREAKDOWNS[f].items()]):
        w(line)
    w("")
lit = BREAKDOWNS["literal"]
inc = lit.get("literal written in the loading call", {})
oth = {k: v for k, v in lit.items() if k != "literal written in the loading call"}
w(f"Reading of C: identities written in the loading call are found by at least one configuration in {inc.get('found_by_any', 0)} of "
  f"{inc.get('relations', 0)} cases; every other relation is found in {sum(v['found_by_any'] for v in oth.values())} of "
  f"{sum(v['relations'] for v in oth.values())} cases. This contrast rests on a mechanical string test, not on the disowned binding labels. "
  "Dataset relations by loading call: " + "; ".join(
      f"{code(k)} {v['found_by_any']} of {v['relations']} found (finders {dict(v['configs_finding'])}; miss reasons {dict(v['miss_reasons'])})"
      for k, v in ds_by_callee.items()) + ".")
w("")
repo_none = Counter(x[0] for x in RELS if not det[x])
w(f"By repository: misses by all nine fall in {len(repo_none)} of the {len({x[0] for x in RELS})} repositories with a determined relation: "
  + ", ".join(f"{r} {n}" for r, n in repo_none.most_common()) + ".")
w("")
w("### C4. Five concrete identities missed by all nine configurations")
w("")
for m in missed_rows:
    calls = "; ".join(f"{s0['file']}:{s0['start_line']}-{s0['end_line']} {code(' '.join(s0['call'].split()))}" for s0 in m["sites"])
    w(f"- {code(m['repository'])} @ {m['sha'][:12]} | {m['type']} {code(m['identity'])} | sites: {calls} | library {m['sites'][0]['library']} "
      f"| {m['literal']} | per-configuration miss reasons: {dict(Counter(m['miss_reason_by_configuration'].values()))}")
w("")

# ---- Part D
w("## Part D. Motivating-example candidates (ranked)")
w("")
for i, c in enumerate(cand_rows, 1):
    lic = "; ".join(f"{x['file']}: {x['first_line']}" for x in c["licence"]) or "no LICENSE file in the snapshot"
    w(f"### D{i}. {c['repository']} (commit {c['sha']}; licence: {lic})")
    w("")
    w(c["point"])
    w("")
    for e in c["excerpt"]:
        w(f"`{e['file']}`, lines {e['start']}-{e['end']}:")
        w("")
        w("```python")
        for j, ln in enumerate(e["lines"]):
            w(f"{e['start'] + j:4d}  {ln}")
        w("```")
        w("")
    w("Reference sites in the excerpt:")
    w("")
    for s in c["reference_sites_in_excerpt"]:
        if s["determined"]:
            for idd in s["identities"]:
                w(f"- {code(s['site'])} {s['type']}, determined {code(idd['id'])}: found by {idd['found_by'] or 'none'}; missed by "
                  f"{len(idd['missed_by'])} ({dict(Counter(idd['missed_by'].values()))})")
        else:
            w(f"- {code(s['site'])} {s['type']}, eligible={s['eligible']}, undetermined; reason: \"{s['reason']}\"")
    w("")
    w(f"Undetermined eligible sites in the whole repository by reason prefix: {c['undetermined_sites_in_repository']}. "
      f"All determined relations: " + "; ".join(f"{r['type']} {code(r['identity'])} found by {len(r['found_by'])}/9" for r in c["all_reference_relations"]) + ".")
    w("")
    w("What each configuration emitted (verbatim, label = decision:reason_tag):")
    w("")
    for lab, lst in c["emitted_by_configuration"].items():
        if not lst:
            w(f"- {lab}: nothing")
            continue
        byl = defaultdict(list)
        for r in lst:
            byl[r["label"]].append(f"{r['emitted']}" + (" [dataset]" if r["type"] == "dataset" else ""))
        w(f"- {lab} ({len(lst)}): " + "; ".join(f"{k}: " + ", ".join(code(v) for v in vs) for k, vs in sorted(byl.items())))
    w("")

# ---- claims
w("## Things the paper currently says that the data contradicts or does not support")
w("")
cl = claims["design.tex 'Two rules decide most records'"]
w(f"1. design.tex (Output audit): \"Two rules decide most records.\" Over the {cl['records_in_paper_table']:,} records of Table audit, "
  f"rules (a), (a') and (b) decide {cl['decided_by_rules_a_b_alias']:,} ({100 * cl['rule_share']:.1f}%) and the LLM auditor "
  f"{cl['decided_by_llm_auditor']:,}. The sentence holds only without aibomgen-cli ({100 * cl['rule_share_excluding_aibomgen']:.1f}% "
  "decided by rule). Contradicted as written.")
w("2. results.tex RQ1 reports the undetermined share by origin channel (recomputed here from bundle/sites.json, equal weights: "
  + ", ".join(f"{k} {v['undetermined']}/{v['sites']} = {v['share']:.2f}" for k, v in U_c.items()) + ") and builds a finding on it (\"depends largely on where that value originates\"). U_c is computed from "
  f"the origin-channel label, whose AC1 is {claims['results.tex U_c by origin channel uses the channel field']['channel_ac1']:.3f} and "
  "failed G3'. The appendix and Discussion disown binding-path labels only for Table binding and recall by binding class, not for U_c; "
  "the coverage check already flags the command-line interval. Not contradicted, but not supported at the level the paper requires of its other fields.")
w("3. results.tex RQ2: \"Two configurations recover no identity ... and their output explains why. ... none of these 561 records has "
  "the form of a Hub identity.\" True, and the raw output adds a sharper reason: hts-aibom's Hugging Face rules fire "
  f"({', '.join(f'{k}: {v['records']} records' for k, v in hts_hf_out.items())}) but the record names the rule, not the identity; "
  "operational-aibom's records are hosted-API, local-model and dataset names without namespace. Supported; can be made concrete.")
cr = claims["results.tex RQ1 527 external (60%) and 155 legacy alias (18%)"]
rr = claims["results.tex 'Of the 801 runs, 799 completed'"]
w(f"4. Checked and supported: RQ1 reason counts (missing external value/config {cr['missing external value/config']} = "
  f"{100 * cr['missing external value/config'] / cr['eligible']:.1f}% of {cr['eligible']} eligible sites; ambiguous alias "
  f"{cr['ambiguous alias (incl. alias/type)']} = {100 * cr['ambiguous alias (incl. alias/type)'] / cr['eligible']:.1f}%); runs "
  f"{rr['complete']} of {rr['runs']} complete; the T01-only census {claims['results.tex T01-only census 8,129 / 76 / 15']}; "
  f"31 confirmed identities outside the reference, 26 at undetermined sites ({claims[CLAIM31]}); "
  f"`--deep` leaves the found relations identical (all {deep_extra['deep_only_records']} extra records invalid); invalid records "
  "without Hub form are " + ", ".join(f"{100 * v:.0f}%" for v in claims["results.tex 'almost all invalid lack Hub form' (8 configs)"].values())
  + " of the invalid records of the eight configurations other than aibomgen-cli; Table audit reconciles exactly.")
w("")
# ------------------------------------------------------------------ LaTeX tables for the paper
AUDIT_CAUSES_TEX = ROOT / "paper/tosem/tables/audit_causes.tex"
MISSES_TEX = ROOT / "paper/tosem/tables/misses.tex"
FACTS_MD = ROOT / "architecture-review/facts-for-prose.md"


def tnum(n):
    return f"{n:,}".replace(",", "{,}")


# Table 1: audit by cause. Columns follow tables/audit.tex plus the C1..C6 split.
ac_rows = {}
for t in PAPER_TOOLS:
    c, d = cause_tool[t], dec_tool[t]
    row = {"emitted": d.total(), "confirmed": c["confirmed"], "legacy": c["legacy alias (listed separately)"],
           **{cid: c[cid] for cid in CIDS}}
    row["invalid"] = row["C1"] + row["C2"] + row["C3"] + row["C4"]
    row["unsub"] = row["C5"] + row["C6"]
    emitted, conf, unsub, inval, nohub, legacy = tex_rows[t]          # tables/audit.tex column order
    assert row["invalid"] == inval == d["invalid"], (t, "invalid")
    assert row["C1"] + row["C2"] == nohub, (t, "no hub form")
    assert row["unsub"] == unsub == d["unsubstantiated"], (t, "unsubstantiated")
    assert row["confirmed"] == conf and row["legacy"] == legacy and row["emitted"] == emitted, (t, "confirmed/legacy/emitted")
    assert row["emitted"] == row["confirmed"] + row["legacy"] + row["invalid"] + row["unsub"], (t, "row sum")
    ac_rows[t] = row
G4, G6 = r"@{\hspace{3.5pt}}", r"@{\hspace{6pt}}"
tex = [r"\begin{tabular}{@{}l" + (G4 + "r") * 3 + G6 + "r" + (G4 + "r") * 4 + G6 + "r" + (G4 + "r") * 2 + "@{}}",
       r"\toprule",
       r" & & & & \multicolumn{5}{c}{Invalid} & \multicolumn{3}{c}{Unsubstantiated} \\",
       r"\cmidrule(lr){5-9}\cmidrule(l){10-12}",
       r" & & & & & & & Non- & & & & No \\",
       r" & & Con- & Legacy & & No & Bare & Hub & Mis- & & Docs & loading \\",
       r"Configuration & Emitted & firmed & alias & All & identity & name & string & recorded & All & only & site \\",
       r"\midrule"]
for t in PAPER_TOOLS:
    r = ac_rows[t]
    tex.append(" & ".join([TEXLABEL[t]] + [tnum(r[k]) for k in ("emitted", "confirmed", "legacy", "invalid", "C1", "C2", "C3", "C4",
                                                              "unsub", "C5", "C6")]) + r" \\")
    if t == AIBOM[-1]:
        tex.append(r"\midrule")
tex += [r"\bottomrule", r"\end{tabular}", ""]
AUDIT_CAUSES_TEX.write_text("\n".join(tex))

# Table 2: relations found, by recorded attribute (mechanical fields only)
ZERO_TOOLS = [codes["hts-aibom_default.json"], codes["operational-aibom_default.json"]]
MISS_COLS = [(T01, r"\texttt{aibomgen}", r"\texttt{-cli}"), (codes["airom_pinned-rules.json"], "", r"\texttt{airom}"),
             (codes["cdxgen_aibom.json"], r"\texttt{cdxgen}", "AIBOM"), (codes["cdxgen_t-ai.json"], r"\texttt{cdxgen}", "T-AI"),
             (codes["deltacodec-aibom-cli_default.json"], "", r"\texttt{deltacodec}"), (T15, "", r"\texttt{trusera}")]
LIT_ROWS = [("literal written in the loading call", "At the loading site"),
            ("literal elsewhere in a .py file", "Elsewhere in a Python file"),
            ("literal only in notebooks (.ipynb)", "Only in a notebook"),
            ("string not present literally in any in-scope file", "In no file of the source tree")]
assert set(BREAKDOWNS["literal"]) == {k for k, _ in LIT_ROWS}, set(BREAKDOWNS["literal"])
MAIN_CALLEES = ["from_pretrained", "load_dataset", "snapshot_download", "hf_hub_download"]
OTHER_CALLEES = sorted(set(BREAKDOWNS["callee"]) - set(MAIN_CALLEES))
assert OTHER_CALLEES == sorted(["SentenceTransformer", "from_hparams", "pipeline", "hf_hub_download+load_dataset"]), OTHER_CALLEES


def group_row(xs):
    row = {"relations": len(xs), "any": sum(bool(det[x]) for x in xs), **{t: sum(t in det[x] for x in xs) for t in AIBOM}}
    assert row[T14] == row[T15], "trusera --deep and default differ"
    assert all(row[t] == 0 for t in ZERO_TOOLS), "hts-aibom/operational-aibom found a relation"
    return row


BLOCKS = [("Where the identity string is written",
           [(lab, [x for x in RELS if ATTR[x]["literal"] == k]) for k, lab in LIT_ROWS]),
          ("Loading function",
           [(r"\texttt{" + c.replace("_", r"\_") + "}", [x for x in RELS if ATTR[x]["callee"] == c]) for c in MAIN_CALLEES]
           + [("Other", [x for x in RELS if ATTR[x]["callee"] in OTHER_CALLEES])]),
          ("Relation type", [("Model", [x for x in RELS if x[1] == "model"]), ("Dataset", [x for x in RELS if x[1] == "dataset"])])]
misses_rows = {}
ALLROW = group_row(RELS)
for bname, items in BLOCKS:
    rows = [(lab, group_row(xs)) for lab, xs in items]
    misses_rows[bname] = rows
    for k in ["relations", "any"] + AIBOM:
        assert sum(r[k] for _, r in rows) == ALLROW[k], (bname, k)
    assert sum(r["relations"] for _, r in rows) == len(RELS) == 95
assert dict(misses_rows["Loading function"])["Other"]["relations"] == 6
# per-configuration totals are the relations whose identity the configuration's complete runs emitted with the same type;
# rebuilding the S1 recall numerator (macro over repositories) from exactly these found sets must give inventory_T*.json
for t in AIBOM:
    for ty in ("model", "dataset"):
        repos_ = sorted({x[0] for x in RELS if x[1] == ty})
        num = sum(sum(t in det[x] for x in RELS if x[0] == rp and x[1] == ty) / sum(1 for x in RELS if x[0] == rp and x[1] == ty)
                  for rp in repos_)
        assert abs(num - inventories[t][ty]["c2"]["s1"]["numerator"]) < 1e-9, (t, ty)
    assert ALLROW[t] == sum(x[2] in G[(x[0], t, x[1])] for x in RELS), t
ncol = 3 + len(MISS_COLS)
GM = r"@{\hspace{4.5pt}}"
def _hd(x):  # centred header cell
    return r"\multicolumn{1}{" + GM + "c}{" + x + "}"
tex = [r"\begin{tabular}{@{}l" + (GM + "r") * (ncol - 1) + "@{}}", r"\toprule",
       " & & " + _hd("Found") + " & " + " & ".join(_hd(a) for _, a, _ in MISS_COLS[:-1]) + " & "
       + r"\multicolumn{1}{" + GM + "c@{}}{" + MISS_COLS[-1][1] + r"} \\",
       r"Relations grouped by & " + _hd("Relations") + " & " + _hd("by any") + " & "
       + " & ".join(_hd(b) for _, _, b in MISS_COLS[:-1]) + " & "
       + r"\multicolumn{1}{" + GM + "c@{}}{" + MISS_COLS[-1][2] + r"} \\",
       r"\midrule"]


def misses_line(lab, r):
    return " & ".join([lab, tnum(r["relations"]), tnum(r["any"])] + [tnum(r[t]) for t, _, _ in MISS_COLS]) + r" \\"


for i, (bname, rows) in enumerate(misses_rows.items()):
    if i:
        tex.append(r"\midrule")
    tex.append(rf"\multicolumn{{{ncol}}}{{@{{}}l}}{{\textit{{{bname}}}}} \\")
    tex += [misses_line(r"\quad " + lab, r) for lab, r in rows]
tex += [r"\midrule", misses_line("All relations", ALLROW), r"\bottomrule", r"\end{tabular}", ""]
MISSES_TEX.write_text("\n".join(tex))

# ------------------------------------------------------------------ facts for the prose (each value stored under OUT["facts"])
F = {}
ex_t01 = [k for k in recs if k[1] in PAPER_TOOLS and k[1] != T01]
F["audit_decided_by"] = {"records": paper_total, "by_rules": rule_decided, "by_llm_auditor": llm_decided,
                         "without_aibomgen": {"records": len(ex_t01), "by_rules": sum(LAB[k][2].startswith("rule") for k in ex_t01),
                                              "by_llm_auditor": sum(LAB[k][2].startswith("LLM") for k in ex_t01)}}
assert F["audit_decided_by"]["by_rules"] + F["audit_decided_by"]["by_llm_auditor"] == paper_total
CAUSE_NAME = {"C1": "No identity", "C2": "Bare name", "C3": "Non-Hub string", "C4": "Mis-recorded", "C5": "Docs only",
              "C6": "No loading site"}
F["causes"] = {cid: {"column": CAUSE_NAME[cid], "records": tot[cid], "share_of_all": tot[cid] / paper_total,
                     "records_other_13": tot2[cid], "share_of_other_13": tot2[cid] / nt01,
                     "top_configurations": [[lab, n] for lab, n, _ in conc[cid][:3]]} for cid in CIDS}
F["aibomgen"] = {"markdown_inline_only_records": sum(t01_markdown_only.values()), "markdown_inline_only_invalid": t01_markdown_only["invalid"],
                 "llm_audited_records": sum(t01_hitkind.values()),
                 "llm_audited_only_in_docs_or_text": sum(t01_hitkind_dec["only in documentation/text files"].values()),
                 "type_and_form": dict(type_canon[T01])}
assert F["aibomgen"]["llm_audited_records"] == sum(1 for k in recs if k[1] == T01 and LAB[k][2].startswith("LLM"))
F["no_hub_top_strings"] = {}
for t in AIBOM:
    if t == T01:
        continue
    lst = []
    for s, n in top_a[t][:3]:
        cats = Counter(v for k in recs if k[1] == t and k[3] == s and LAB[k][1] in ("malformed", "malformed_or_noncanonical")
                       for v in (prop_value(t, RAWINFO.get(k, [])) or ["(none)"]))
        lst.append({"string": s, "records": n, "tool_category": dict(cats)})
    F["no_hub_top_strings"][LABEL[t]] = {"category_property": PROP_NAME[t], "top3": lst}
F["trusera_deep_vs_default"] = {**deep_extra, "found_relations_identical": all((T14 in det[x]) == (T15 in det[x]) for x in RELS)}
F["hts_aibom_hf_rules"] = hts_hf_out
lit = BREAKDOWNS["literal"]
F["rq2"] = {
    "found_by_n": {ty: dict(sorted(n_det_dist[ty].items())) for ty in ("model", "dataset", "all")},
    "max_configs_finding_one_relation": max(n_det_dist["all"]),
    "union": {ty: {**{k: union[ty][k] for k in union[ty] if k != "best_single"}, "best_single": LABEL[union[ty]["best_single"]]}
              for ty in ("model", "dataset")},
    "in_loading_call": {"relations": lit["literal written in the loading call"]["relations"],
                        "found_by_any": lit["literal written in the loading call"]["found_by_any"]},
    "all_other": {"relations": sum(v["relations"] for k, v in lit.items() if k != "literal written in the loading call"),
                  "found_by_any": sum(v["found_by_any"] for k, v in lit.items() if k != "literal written in the loading call")},
    "dataset_by_callee": {k: {"relations": v["relations"], "found_by_any": v["found_by_any"], "finders": dict(v["configs_finding"]),
                              "misses_emitted_with_other_type": v["miss_reasons"]["emitted with the other relation type"],
                              "relations_with_an_other_type_miss": sum(1 for x in RELS if x[1] == "dataset" and ATTR[x]["callee"] == k
                                                                       and "emitted with the other relation type" in MISS[x].values())}
                          for k, v in ds_by_callee.items()},
    "canonical_dataset_records": {LABEL[t]: type_canon[t]["dataset/canonical"] for t in AIBOM},
    "repositories_with_relation_missed_by_all": len(repo_none), "repositories_with_relation": len({x[0] for x in RELS}),
}
assert F["rq2"]["found_by_n"]["all"][0] == F["rq2"]["found_by_n"]["model"][0] + F["rq2"]["found_by_n"]["dataset"][0]
d1 = cand_rows[0]
assert d1["repository"] == "jax-explorer__ComfyUI-DreamO"
d1_dec = Counter(LAB[k][0] for k in recs if k[0] == d1["repository"] and k[1] in AIBOM)
d1_inv = [(LABEL[k[1]], k[3]) for k in sorted(recs) if k[0] == d1["repository"] and k[1] in AIBOM and LAB[k][0] == "invalid"]
pick = []
for want, n in ((T01, 2), (codes["cdxgen_aibom.json"], 2), (codes["hts-aibom_default.json"], 1), (T15, 1), (T14, 2)):
    pick += [(LABEL[k[1]], k[3]) for k in sorted(recs) if k[0] == d1["repository"] and k[1] == want and LAB[k][0] == "invalid"][:n]
F["dreamo"] = {"repository": d1["repository"], "commit": d1["sha"], "licence": d1["licence"], "file": "nodes/comfy_nodes.py",
               "sites": [{"site": s["site"], "call": " ".join(s["call"].split()), "determined": s["determined"], "reason": s["reason"],
                          "identities": s["identities"]} for s in d1["reference_sites_in_excerpt"]],
               "emitted_by_nine": {"total": sum(d1_dec.values()), **dict(d1_dec)},
               "invalid_examples": pick}
F["other_candidates"] = [{"repository": c["repository"], "commit": c["sha"], "point": c["point"],
                          "relations": c["all_reference_relations"],
                          "undetermined": [(s["site"], s["reason"]) for s in c["reference_sites_in_excerpt"] if not s["determined"]]}
                         for c in cand_rows[1:]]
TABLE_EXAMPLES = [("C1", codes["hts-aibom_default.json"], "LOG-postech__Sassha", "dataset", "Hugging Face dataset load"),
                  ("C2", codes["operational-aibom_default.json"], "declare-lab__HyperTTS", "model", "o3"),
                  ("C3", T01, "mage-ai__mage-ai", "model", "PWD/etc"),
                  ("C4", codes["airom_pinned-rules.json"], "LiewFeng__TeaCache", "model", "black-forest-labs/flux.1-dev"),
                  ("C5", codes["cdxgen_aibom.json"], "jax-explorer__ComfyUI-DreamO", "model", "ZhengPeng7/BiRefNet"),
                  ("C6", codes["cdxgen_t-ai.json"], "h9-tec__KV-planner", "model", "meta-llama/Llama-3-8b-hf")]
F["example_table"] = []
for cid, t, repo, ty, s in TABLE_EXAMPLES:
    k = (repo, t, ty, s)
    assert k in recs and TAG2CAUSE[f"{LAB[k][0]}:{LAB[k][1]}"] == cid, k
    ev, src = evidence_for(k)
    f_, n_ = parse_loc(ev)
    lines = file_lines(repo, f_)
    assert lines and n_ and 1 <= n_ <= len(lines), k
    F["example_table"].append({"cause": cid, "column": CAUSE_NAME[cid], "configuration": LABEL[t], "repository": repo,
                               "emitted": s, "type": ty, "label": f"{LAB[k][0]}:{LAB[k][1]}", "source": f"{f_}:{n_}",
                               "evidence_source": src, "line": lines[n_ - 1].strip(), "sha": recs[k]["sha"]})
# ------------------------------------------------------------------ aibomgen-cli: which detector produced its recovered relations
# aibomgen-cli writes, per emitted component, `aibomgen.evidence` ("<detector> at line N: <text>", several joined by ". ")
# and one `aibomgen.path` (the file the evidence lines refer to). Detector names are parsed by prop_value().
def t01_evidence(k):
    infos = RAWINFO.get(k, [])
    paths = sorted({(i.get("props", {}).get("aibomgen.path") or "").removeprefix("/work/target/") for i in infos} - {""})
    lines = sorted({int(n) for i in infos for n in re.findall(r"[A-Za-z_]+ at line (\d+)", i.get("props", {}).get("aibomgen.evidence") or "")})
    return prop_value(T01, infos), paths, lines


def path_class(p):
    e = ext(p)
    if e in (".py", ".ipynb"):
        return "code (.py/.ipynb)"
    if e in DOC_EXT or Path(p).name.upper().startswith("README"):
        return "documentation/text"
    return f"other ({e or 'no extension'})"


def support_class(dets, paths):
    if any(d != "markdown_inline" for d in dets) or any(path_class(p) == "code (.py/.ipynb)" for p in paths):
        return "code detector or .py/.ipynb evidence"
    if dets == ["markdown_inline"] and all(path_class(p) == "documentation/text" for p in paths):
        return "markdown_inline only, documentation/text evidence only"
    return "markdown_inline only, other evidence file"


t01_rec = []
for x in RELS:
    if T01 not in det[x]:
        continue
    k = (x[0], T01, x[1], x[2])
    assert k in recs and LAB[k][0] == "confirmed", k
    dets, paths, lines = t01_evidence(k)
    assert dets and paths, k
    t01_rec.append({"repository": x[0], "type": x[1], "identity": x[2], "detectors": dets, "paths": paths, "lines": lines,
                    "path_classes": sorted({path_class(p) for p in paths}), "support": support_class(dets, paths),
                    "where_written": ATTR[x]["literal"]})
assert len(t01_rec) == ALLROW[T01] == 33 and all(r["type"] == "model" for r in t01_rec)
t01_conf = Counter()
for k in recs:
    if k[1] == T01 and LAB[k][0] == "confirmed":
        dets, paths, _ = t01_evidence(k)
        t01_conf[support_class(dets, paths)] += 1
assert sum(t01_conf.values()) == dec_tool[T01]["confirmed"] == 55
md_only = {k for k in recs if k[1] == T01 and prop_value(T01, RAWINFO.get(k, [])) == ["markdown_inline"]}
kept = [k for k in recs if k[1] == T01 and k not in md_only]
mrepos = sorted({x[0] for x in RELS if x[1] == "model"})


def t01_model_recall(drop):
    num = sum(sum(T01 in det[x] and (x[0], T01, "model", x[2]) not in drop for x in RELS if x[0] == rp and x[1] == "model")
              / sum(1 for x in RELS if x[0] == rp and x[1] == "model") for rp in mrepos)
    return num, num / len(mrepos)


num0, r0 = t01_model_recall(set())
assert abs(num0 - inventories[T01]["model"]["c2"]["s1"]["numerator"]) < 1e-9 and len(mrepos) == 29
num1, r1 = t01_model_recall(md_only)
doc_only_examples = []
for r in t01_rec:
    if r["support"].startswith("markdown_inline only"):
        p, n = r["paths"][0], r["lines"][0]
        lines_ = file_lines(r["repository"], p)
        doc_only_examples.append({"repository": r["repository"], "identity": r["identity"], "source": f"{p}:{n}",
                                  "line": lines_[n - 1].strip() if lines_ and 1 <= n <= len(lines_) else None})
F["aibomgen_recovered"] = {
    "relations": t01_rec,
    "by_support": dict(Counter(r["support"] for r in t01_rec)),
    "by_support_and_where_written": {w: dict(Counter(r["support"] for r in t01_rec if r["where_written"] == w))
                                     for w in sorted({r["where_written"] for r in t01_rec})},
    "detectors_on_recovered": dict(Counter(d for r in t01_rec for d in r["detectors"])),
    "evidence_file_class_on_recovered": dict(Counter(c for r in t01_rec for c in r["path_classes"])),
    "confirmed_records_by_support": dict(t01_conf),
    "model_recall_published": {"numerator": num0, "repositories": len(mrepos), "R": r0},
    "model_recall_without_markdown_inline_only_records": {"numerator": num1, "repositories": len(mrepos), "R": r1,
        "relations_found": sum(1 for r in t01_rec if r["support"] == "code detector or .py/.ipynb evidence")},
    "records_without_markdown_inline_only": {"records": len(kept), "by_decision": dict(Counter(LAB[k][0] for k in kept))},
    "doc_only_examples": doc_only_examples[:2],
    "note": "detector names from aibomgen.evidence; evidence file from aibomgen.path (one path per emitted component)",
}
fr = F["aibomgen_recovered"]
P2 = [f"- aibomgen-cli records its detector(s) per component in aibomgen.evidence and one evidence file in aibomgen.path; "
      f"detectors on its {len(t01_rec)} recovered model relations: {fr['detectors_on_recovered']}. [facts.aibomgen_recovered.detectors_on_recovered]",
      f"- aibomgen-cli recovered relations by evidence file class: {fr['evidence_file_class_on_recovered']}. [facts.aibomgen_recovered.evidence_file_class_on_recovered]",
      f"- aibomgen-cli recovered relations by support: {fr['by_support']}. [facts.aibomgen_recovered.by_support]",
      f"- aibomgen-cli recovered relations by support and where the identity is written: {fr['by_support_and_where_written']}. "
      "[facts.aibomgen_recovered.by_support_and_where_written]",
      f"- aibomgen-cli confirmed records (55) by support: {fr['confirmed_records_by_support']}. [facts.aibomgen_recovered.confirmed_records_by_support]",
      f"- aibomgen-cli model recall {r0:.3f} (numerator {num0:.3f} over {len(mrepos)} repositories); dropping its records whose only detector is "
      f"markdown_inline gives {r1:.3f} (numerator {num1:.3f}, {fr['model_recall_without_markdown_inline_only_records']['relations_found']} relations). "
      "[facts.aibomgen_recovered.model_recall_published, .model_recall_without_markdown_inline_only_records]",
      f"- aibomgen-cli without markdown_inline-only records keeps {len(kept)} records: {fr['records_without_markdown_inline_only']['by_decision']}. "
      "[facts.aibomgen_recovered.records_without_markdown_inline_only]"]
P2 += [f"- aibomgen-cli recovered {e['identity']} in {e['repository'].replace('__', '/')} only from documentation text, {e['source']}: "
       f"`{e['line']}` [facts.aibomgen_recovered.doc_only_examples.{i}]" for i, e in enumerate(fr["doc_only_examples"])]
OUT["facts"] = F
OUT["tables"] = {"audit_causes": {LABEL[t]: v for t, v in ac_rows.items()},
                 "misses": {b: [[lab, {(LABEL[k] if k in LABEL else k): v for k, v in r.items()}] for lab, r in rows]
                            for b, rows in misses_rows.items()} | {"All relations": {(LABEL[k] if k in LABEL else k): v for k, v in ALLROW.items()}}}

# facts sheet (flat list; each line ends with its JSON key path in failure-analysis.json)
P = []
fa = F["audit_decided_by"]
P.append(f"- The two audit rules decide {fa['by_rules']:,} of the {fa['records']:,} records in the audit table and the LLM auditor decides "
         f"{fa['by_llm_auditor']:,} ({pct(fa['by_rules'], fa['records'])} by rule). [facts.audit_decided_by]")
fw = fa["without_aibomgen"]
P.append(f"- Without aibomgen-cli, the rules decide {fw['by_rules']:,} of {fw['records']:,} records ({pct(fw['by_rules'], fw['records'])}) and "
         f"the LLM auditor {fw['by_llm_auditor']:,}. [facts.audit_decided_by.without_aibomgen]")
for cid in CIDS:
    c = F["causes"][cid]
    P.append(f"- {cid} ({c['column']}): {c['records']:,} records, {100 * c['share_of_all']:.1f}% of all {paper_total:,} and "
             f"{c['records_other_13']:,} = {100 * c['share_of_other_13']:.1f}% of the {nt01:,} records of the 13 other configurations; "
             f"largest in " + ", ".join(f"{lab} ({n:,})" for lab, n in c["top_configurations"]) + f". [facts.causes.{cid}]")
a = F["aibomgen"]
P.append(f"- aibomgen-cli: {a['markdown_inline_only_records']:,} records come only from its markdown_inline detector, and "
         f"{a['markdown_inline_only_invalid']:,} of them are invalid. [facts.aibomgen.markdown_inline_only_records, .markdown_inline_only_invalid]")
P.append(f"- aibomgen-cli: of its {a['llm_audited_records']:,} records decided by the LLM auditor, {a['llm_audited_only_in_docs_or_text']:,} "
         f"name a string that occurs only in documentation or text files. [facts.aibomgen.llm_audited_only_in_docs_or_text]")
P.append(f"- aibomgen-cli records by type and form: {a['type_and_form']}; it emits {a['type_and_form'].get('dataset/canonical', 0)} "
         f"canonical dataset records. [facts.aibomgen.type_and_form]")
for lab, v in F["no_hub_top_strings"].items():
    P.append(f"- {lab}, most frequent no-Hub-form strings (tool category from {v['category_property']}): " + "; ".join(
        f"\"{x['string']}\" {x['records']} ({', '.join(f'{c} {n}' for c, n in x['tool_category'].items())})" for x in v["top3"])
        + f". [facts.no_hub_top_strings.{lab}]")
td = F["trusera_deep_vs_default"]
P.append(f"- trusera-ai-bom --deep emits {td['deep_records']} records against {td['default_records']} by default: {td['deep_only_records']} extra, "
         f"all invalid ({td['deep_only_by_decision']}), none dropped ({td['default_only_records']}), and the found relations are "
         f"{'identical' if td['found_relations_identical'] else 'DIFFERENT'}. [facts.trusera_deep_vs_default]")
for rule, v in F["hts_aibom_hf_rules"].items():
    P.append(f"- hts-aibom rule {rule} fires in {v['records']} records over {v['repositories']} repositories, "
             f"{v['repositories_with_a_reference_dataset_identity']} of which hold a determined dataset identity; each record carries only "
             f"\"{list(v['emitted_strings'])[0]}\". [facts.hts_aibom_hf_rules.{rule}]")
r2 = F["rq2"]
P.append(f"- Relations found by n of the nine configurations (all 95): {r2['found_by_n']['all']}; none: {r2['found_by_n']['all'][0]} = "
         f"{r2['found_by_n']['model'][0]} model + {r2['found_by_n']['dataset'][0]} dataset; at most {r2['max_configs_finding_one_relation']}. "
         "[facts.rq2.found_by_n]")
for ty in ("model", "dataset"):
    u = r2["union"][ty]
    P.append(f"- Union of the nine configurations, {ty}: {u['relations_found_by_any']} of {u['relations']} relations found, union macro recall "
             f"{u['union_macro_recall']:.2f} against {u['best_single_macro_recall']:.2f} for {u['best_single']}. [facts.rq2.union.{ty}]")
P.append(f"- Identities written in the loading call: {r2['in_loading_call']['found_by_any']} of {r2['in_loading_call']['relations']} found by "
         f"some configuration; all other relations: {r2['all_other']['found_by_any']} of {r2['all_other']['relations']}. "
         "[facts.rq2.in_loading_call, facts.rq2.all_other]")
for k, v in r2["dataset_by_callee"].items():
    P.append(f"- Dataset relations loaded by {k}: {v['found_by_any']} of {v['relations']} found (by {v['finders'] or 'none'}); "
             f"{v['misses_emitted_with_other_type']} misses are the identity emitted as a model, over "
             f"{v['relations_with_an_other_type_miss']} relations. [facts.rq2.dataset_by_callee.{k}]")
P.append("- Canonical dataset records emitted: " + ", ".join(f"{lab} {n}" for lab, n in r2["canonical_dataset_records"].items())
         + ". [facts.rq2.canonical_dataset_records]")
P.append(f"- {r2['repositories_with_relation_missed_by_all']} of the {r2['repositories_with_relation']} repositories with a determined relation "
         "hold at least one relation that all nine configurations miss. [facts.rq2.repositories_with_relation_missed_by_all]")
dr = F["dreamo"]
P.append(f"- Motivating example {dr['repository'].replace('__', '/')}, commit {dr['commit']}, file {dr['file']}, licence "
         f"{dr['licence'][0]['first_line'] if dr['licence'] else 'none'}. [facts.dreamo]")
for s in dr["sites"]:
    if s["determined"]:
        for i in s["identities"]:
            P.append(f"- DreamO {s['site']}: `{s['call']}` determined {i['id']}, found by {', '.join(i['found_by']) or 'none of the nine'}. "
                     "[facts.dreamo.sites]")
    else:
        P.append(f"- DreamO {s['site']}: `{s['call']}` undetermined, reason \"{s['reason']}\". [facts.dreamo.sites]")
e9 = dr["emitted_by_nine"]
P.append(f"- DreamO: the nine configurations emit {e9['total']} records, {e9.get('confirmed', 0)} confirmed, {e9.get('unsubstantiated', 0)} "
         f"unsubstantiated, {e9.get('invalid', 0)} invalid" + (f", {e9['legacy_alias']} legacy alias" if e9.get("legacy_alias") else "")
         + ". [facts.dreamo.emitted_by_nine]")
P.append("- DreamO invalid strings: " + "; ".join(f"\"{s}\" ({lab})" for lab, s in dr["invalid_examples"]) + ". [facts.dreamo.invalid_examples]")
for i, c in enumerate(F["other_candidates"]):
    P.append(f"- Candidate {c['repository'].replace('__', '/')} ({c['commit'][:12]}): {c['point']} [facts.other_candidates.{i}]")
    P.append(f"  Relations: " + "; ".join(f"{r['type']} {r['identity']} found by {len(r['found_by'])}/9 ({', '.join(r['found_by']) or 'none'})"
                                         for r in c["relations"]) + "; undetermined: "
             + "; ".join(f"{s} \"{rsn}\"" for s, rsn in c["undetermined"]) + f". [facts.other_candidates.{i}]")
P += P2
P.append("")
P.append("Example table, one record per cause (strings verbatim; line text verbatim from the frozen checkout, leading whitespace stripped):")
P.append("")
for i, e in enumerate(F["example_table"]):
    P.append(f"- {e['cause']} {e['column']} | {e['configuration']} | {e['repository'].replace('__', '/')} | emitted {e['type']} "
             f"\"{e['emitted']}\" | {e['source']} | `{e['line']}` [facts.example_table.{i}]")
FACTS_MD.write_text("# Facts for the prose (generated by paper/tosem/scripts/make_case_analysis.py; JSON = architecture-review/failure-analysis.json)\n\n"
                    + "\n".join(P) + "\n")
print(f"wrote {rel(AUDIT_CAUSES_TEX)}, {rel(MISSES_TEX)}, {rel(FACTS_MD)} (all table assertions passed)")
OUT_MD.write_text("\n".join(M) + "\n")
OUT_JSON.write_text(json.dumps(OUT, indent=1, sort_keys=False, default=list) + "\n")
print(f"wrote {rel(OUT_MD)} and {rel(OUT_JSON)}")
print(f"reconciliation with audit.tex exact: {RECON_OK}; recall reproduced: {all(v['match'] for v in recall_check.values())}")
print(f"relations {len(RELS)}; found by none {n_det_dist['all'][0]}; union model {union['model']['union_macro_recall']:.3f}, "
      f"dataset {union['dataset']['union_macro_recall']:.3f}")
print("causes (14 paper configs):", {c: tot[c] for c in CIDS})
