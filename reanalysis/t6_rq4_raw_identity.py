"""RQ4 identity-class recall on the typed sample.

Reads the field projection of tool evidence in
data/reanalysis_inputs/tool_identity_fields.jsonl, the included ground truth,
Tier-B artifact identifiers, and recall summary. Component nesting and matching
fields are retained; Syft contributes type names and pip-audit output status.

Identity emission rules (strict = what a CycloneDX/ML-BOM consumer would read as a model/dataset/service):
  model   : component.type == machine-learning-model, purl pkg:huggingface/..., or a component/package
            name/purl/bom-ref equal to one of the repo's study-extracted model IDs (Tier-B model_ids)
  dataset : component.type == data, or name/purl/bom-ref equal to one of the repo's Tier-B dataset_ids
  service : non-empty CycloneDX services[] (cdxgen); trivy has no service concept
  syft    : any artifact_type key containing 'model'/'dataset'/'huggingface' or a metadata type naming them
Lenient proxy (reported separately, NOT a service component): tool listed a provider SDK package whose import
name is in crawler/github_hf_crawler.py:95 SERVICE_IMPORT_MAP (openai, anthropic, google-generativeai, google-genai,
cohere, mistralai, langchain-openai, langchain-anthropic).

Recall unit = same as anonymous_release/data/tool_baseline_typed100/recall_with_cis.json: repository-level,
denominator = ground-truth-positive repos among all 100 (repos with no tool output count as not detected).
"""
import json
import re
from pathlib import Path

from _common import AR, rel, save, wilson

TB = AR / "data/reanalysis_inputs/tool_identity_fields.jsonl"
TOOL_ROWS = [json.loads(line) for line in open(TB)]
EVIDENCE = {t: {r["full_name"]: r["output"] for r in TOOL_ROWS if r["tool"] == t}
            for t in ("cdxgen", "trivy", "syft", "pip_audit")}
GT = AR / "data/tool_baseline_typed100/ground_truth.jsonl"
TIERB = AR / "data/tier_b/derived_round12_full/repo_metrics.jsonl"
REC = AR / "data/tool_baseline_typed100/recall_with_cis.json"

gt = {json.loads(l)["full_name"]: json.loads(l)["ground_truth"] for l in open(GT)}
tb = {json.loads(l)["full_name"]: json.loads(l) for l in open(TIERB)}
norm = lambda s: re.sub(r"[-_.]+", "-", s.lower())
SDK = {norm(x) for x in ["openai", "anthropic", "google-generativeai", "google-genai", "cohere", "mistralai",
                         "langchain-openai", "langchain-anthropic"]}
CLASSES = ["model", "dataset", "service"]


def ids_for(fn):
    r = tb.get(fn)
    if r is None:
        return None, None
    return {x.lower() for x in r.get("model_ids", [])}, {x.lower() for x in r.get("dataset_ids", [])}


def walk(cs):
    for c in cs or []:
        yield c
        yield from walk(c.get("components"))


def cdxgen(fn):
    j = EVIDENCE["cdxgen"].get(fn)
    if j is None:
        return None
    mids, dids = ids_for(fn)
    hit = {k: [] for k in CLASSES}
    sdk = []
    for c in walk(j.get("components")):
        fields = {str(c.get(k, "")).lower() for k in ("name", "purl", "bom-ref")} | {f"{c.get('group','')}/{c.get('name','')}".lower()}
        t, purl = c.get("type"), str(c.get("purl", ""))
        if t == "machine-learning-model" or purl.startswith("pkg:huggingface/") or (mids and fields & mids):
            hit["model"].append(c.get("name"))
        if t == "data" or (dids and fields & dids):
            hit["dataset"].append(c.get("name"))
        if norm(str(c.get("name", ""))) in SDK:
            sdk.append(c.get("name"))
    if j.get("services"):
        hit["service"] = [s.get("name") for s in j["services"]]
    types = sorted({c.get("type") for c in walk(j.get("components"))})
    return {"hit": hit, "sdk": sorted(set(sdk)), "component_types": types, "services_len": len(j.get("services") or [])}


def trivy(fn):
    j = EVIDENCE["trivy"].get(fn)
    if j is None:
        return None
    mids, dids = ids_for(fn)
    hit = {k: [] for k in CLASSES}
    sdk = []
    for r in j.get("Results") or []:
        for pk in r.get("Packages") or []:
            fields = {str(pk.get(k, "")).lower() for k in ("Name", "ID")} | {str((pk.get("Identifier") or {}).get("PURL", "")).lower()}
            if any(f.startswith("pkg:huggingface/") for f in fields) or (mids and fields & mids):
                hit["model"].append(pk.get("Name"))
            if dids and fields & dids:
                hit["dataset"].append(pk.get("Name"))
            if norm(str(pk.get("Name", ""))) in SDK:
                sdk.append(pk.get("Name"))
    return {"hit": hit, "sdk": sorted(set(sdk)), "result_types": sorted({str(r.get("Type")) for r in j.get("Results") or []})}


syft_rows = EVIDENCE["syft"]
pip_rows = EVIDENCE["pip_audit"]


def syft(fn):
    r = syft_rows.get(fn)
    if r is None:
        return None
    keys = [k.lower() for k in list(r.get("artifact_type_counts", {})) + list(r.get("metadata_type_counts", {}))]
    m = [k for k in keys if "model" in k or "huggingface" in k]
    d = [k for k in keys if "dataset" in k]
    return {"hit": {"model": m, "dataset": d, "service": []}, "sdk": None, "type_keys": sorted(set(keys))}


def pip_audit(fn):
    r = pip_rows.get(fn)
    if r is None:
        return None
    return {"hit": {"model": [], "dataset": [], "service": []}, "sdk": None, "status": r.get("status")}


TOOLS = {"cdxgen": cdxgen, "trivy": trivy, "syft": syft, "pip_audit": pip_audit}
res = {t: {fn: f(fn) for fn in gt} for t, f in TOOLS.items()}
pub = json.load(open(REC))["by_class"]
out = {
    "inputs": [rel(GT), rel(TIERB), rel(REC), rel(TB)],
    "n_repos": len(gt),
    "repos_without_tier_b_ids": sorted(fn for fn in gt if fn not in tb),
    "coverage": {t: {"with_output": sum(v is not None for v in res[t].values()),
                     "missing": sorted(fn for fn, v in res[t].items() if v is None),
                     "evidence_level": {"cdxgen": "raw CycloneDX JSON", "trivy": "raw trivy JSON",
                                        "syft": "summary type counts only (raw JSON not persisted)",
                                        "pip_audit": "summary counts only (no component list persisted)"}[t]}
                 for t in TOOLS},
    "gt_positive_repos": {k: sum(v[k] for v in gt.values()) for k in CLASSES},
    "by_class": {}, "identity_emissions": [],
    "cdxgen_component_types_seen": sorted({t for v in res["cdxgen"].values() if v for t in v["component_types"]}),
    "cdxgen_repos_with_nonempty_services": sum(1 for v in res["cdxgen"].values() if v and v["services_len"]),
    "trivy_result_types_seen": sorted({t for v in res["trivy"].values() if v for t in v["result_types"]}),
    "syft_type_keys_seen": sorted({t for v in res["syft"].values() if v for t in v["type_keys"]}),
}
for k in CLASSES:
    npos = out["gt_positive_repos"][k]
    cell = {"gt_positive_repos": npos}
    for t in TOOLS:
        det = {fn for fn, v in res[t].items() if v and v["hit"][k]}
        tp = sum(gt[fn][k] for fn in det)
        cell[t] = {"emitted_repos": len(det), "tp": tp, "fp": len(det) - tp, "recall": round(tp / npos, 4),
                   "wilson95": wilson(tp, npos), "published_tp": pub[k][t]["tp"]}
        for fn in sorted(det):
            out["identity_emissions"].append({"tool": t, "class": k, "repo": fn, "gt": gt[fn][k], "evidence": res[t][fn]["hit"][k][:5]})
    out["by_class"][k] = cell
pooled_pos = sum(out["gt_positive_repos"].values())
out["pooled_identity"] = {t: {"tp": sum(out["by_class"][k][t]["tp"] for k in CLASSES), "gt": pooled_pos,
                              "wilson95": wilson(sum(out["by_class"][k][t]["tp"] for k in CLASSES), pooled_pos)} for t in TOOLS}
lp = {}
for t in ("cdxgen", "trivy"):
    det = {fn for fn, v in res[t].items() if v and v["sdk"]}
    tp = sum(gt[fn]["service"] for fn in det)
    lp[t] = {"repos_listing_provider_sdk": len(det), "tp_vs_service_gt": tp, "fp": len(det) - tp,
             "recall": round(tp / out["gt_positive_repos"]["service"], 4), "wilson95": wilson(tp, out["gt_positive_repos"]["service"]),
             "repos": {fn: res[t][fn]["sdk"] for fn in sorted(det)}}
out["lenient_service_sdk_package_proxy"] = lp
save("T6", out)
print(json.dumps({k: out[k] for k in out if k not in ("inputs",)}, indent=1)[:6000])
