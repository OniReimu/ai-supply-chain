#!/usr/bin/env python3
"""
R1.2 advanced-flag negative control (internal review Q1/W-E3).

Re-runs the classic SBOM tools on the cached Sample-30 repos with their
*strongest* feature flags enabled, to refute the "underconfigured baseline"
concern:

  syft   : --override-default-catalogers all   (every cataloger, incl. non-default)
  trivy  : --scanners vuln,misconfig,secret,license  (+ IaC + secret + license)
  cdxgen : --deep                              (deep evidence, auto language)
  pip-audit: no identity-capable flag exists (reads manifests only); covered by
             the existing online-mode sensitivity (tab:pip-audit-sensitivity).

Skeptic-proof design: we do NOT rely on a detector that hard-codes model=False.
For each tool we dump the FULL set of emitted component/finding TYPES across all
30 repos. The claim "tools cannot surface AI-identity artifacts" is then a
positive demonstration that the tool output ontology has no model/dataset/service
category, not an assumption.

Output: data/tool_baseline_30_advanced/advanced_summary.json (+ raw per-tool json)
"""
import json, os, subprocess, collections
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOS = ROOT / "data/tool_baseline_30/repos"
GT = json.load(open(ROOT / "data/tool_baseline_30/tool_coverage_summary.json"))
OUT = ROOT / "data/tool_baseline_30_advanced"
OUT.mkdir(exist_ok=True)
(OUT / "raw").mkdir(exist_ok=True)

SYFT = ROOT / "bin/syft"
TRIVY = ROOT / "bin/trivy"
PIPAUDIT = ROOT / ".venv39/bin/pip-audit"
TRIVY_CACHE = ROOT / "data/tool_baseline_30_ext/trivy_cache"
IDENTITY = {"model", "dataset", "service"}


def run(cmd, timeout, env=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **(env or {})}, cwd=str(ROOT))
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return None, "", "timeout"


# CycloneDX uses several shapes for identity-layer concepts; normalize them all.
CDX_IDENTITY_ALIASES = {"machine-learning-model": "model", "ml-model": "model",
                        "model": "model", "data": "dataset", "dataset": "dataset",
                        "service": "service"}


def syft_types(payload):
    return collections.Counter(str(a.get("type") or "") for a in payload.get("artifacts", []))


def cdxgen_types(payload):
    return collections.Counter(str(c.get("type") or "") for c in payload.get("components", []))


def cdxgen_identity(payload):
    """Identity signals cdxgen could emit: ML/data component types + top-level services[]."""
    hits = collections.Counter()
    for c in payload.get("components") or []:
        norm = CDX_IDENTITY_ALIASES.get(str(c.get("type") or "").lower())
        if norm:
            hits[norm] += 1
    svc = payload.get("services") or []          # CycloneDX services[] is separate from components[]
    if svc:
        hits["service"] += len(svc)
    return hits


def trivy_classes(payload):
    c = collections.Counter()
    for r in payload.get("Results") or []:
        klass = str(r.get("Class") or "")
        c[klass] += len(r.get("Vulnerabilities") or []) + len(r.get("Misconfigurations") or []) \
            + len(r.get("Secrets") or []) + len(r.get("Licenses") or [])
    return c


def main():
    repo_dirs = sorted(d for d in REPOS.iterdir() if d.is_dir())
    versions = {
        "syft": run([str(SYFT), "version", "-o", "json"], 30)[1],
        "trivy": run([str(TRIVY), "--version", "-f", "json"], 30)[1],
    }
    agg = {t: collections.Counter() for t in ("syft", "trivy", "cdxgen")}
    cdx_identity = collections.Counter()          # normalized identity signals from cdxgen
    per_repo = []
    n_ok = collections.Counter()
    n_syft_fallback = 0
    repos_with_identity = set()

    for i, rd in enumerate(repo_dirs, 1):
        full = rd.name.replace("__", "/", 1)
        row = {"repo": full}
        print(f"[{i}/{len(repo_dirs)}] {full}", flush=True)

        # --- syft, all catalogers (track fallback so the advanced claim is honest) ---
        rc, out, err = run([str(SYFT), "-o", "json",
                            "--override-default-catalogers", "all", f"dir:{rd}"], 360)
        row["syft_advanced"] = (rc == 0 and bool(out.strip()))
        if not row["syft_advanced"]:              # flag rejected/failed → record fallback
            n_syft_fallback += 1
            rc, out, err = run([str(SYFT), "-o", "json", f"dir:{rd}"], 360)
        if rc == 0 and out.strip():
            try:
                p = json.loads(out); n_ok["syft"] += 1
                t = syft_types(p); agg["syft"] += t
                row["syft_artifact_types"] = dict(t)
            except json.JSONDecodeError:
                row["syft_artifact_types"] = "parse_error"

        # --- trivy, all scanners (delete stale output; gate on rc==0) ---
        tout = OUT / "raw" / f"{rd.name}.trivy.json"
        tout.unlink(missing_ok=True)
        rc, out, err = run([str(TRIVY), "fs", "--format", "json", "--scanners",
                            "vuln,misconfig,secret,license", "--list-all-pkgs",
                            "--skip-db-update", "--skip-check-update", "--quiet",
                            "-o", str(tout), str(rd)], 360,
                           env={"TRIVY_CACHE_DIR": str(TRIVY_CACHE),
                                "TRIVY_CHECK_FOR_APP_UPDATE": "false"})
        if rc == 0 and tout.exists():
            try:
                p = json.loads(tout.read_text()); n_ok["trivy"] += 1
                t = trivy_classes(p); agg["trivy"] += t
                row["trivy_classes"] = dict(t)
            except json.JSONDecodeError:
                row["trivy_classes"] = "parse_error"

        # --- cdxgen, deep (delete stale output; gate on rc==0; check CycloneDX identity shapes) ---
        cout = OUT / "raw" / f"{rd.name}.cdxgen.json"
        cout.unlink(missing_ok=True)
        rc, out, err = run(["npx", "-y", "@cyclonedx/cdxgen@latest", "--deep",
                            "-o", str(cout), str(rd)], 300,
                           env={"FETCH_LICENSE": "false", "CDXGEN_DEBUG_MODE": "false"})
        if rc == 0 and cout.exists():
            try:
                p = json.loads(cout.read_text()); n_ok["cdxgen"] += 1
                t = cdxgen_types(p); agg["cdxgen"] += t
                row["cdxgen_types"] = dict(t)
                ident = cdxgen_identity(p)
                if ident:
                    cdx_identity += ident
                    row["cdxgen_identity"] = dict(ident)
                    repos_with_identity.add(full)
            except json.JSONDecodeError:
                row["cdxgen_types"] = "parse_error"
        per_repo.append(row)

    # identity-category check: does ANY tool emit a model/dataset/service signal?
    identity_hits = {t: [k for k in agg[t] if k.lower() in IDENTITY] for t in agg}
    identity_hits["cdxgen_normalized"] = dict(cdx_identity)   # incl. ML/data types + services[]
    summary = {
        "n_repos": len(repo_dirs),
        "tool_run_ok": dict(n_ok),
        "syft_fallback_to_default_count": n_syft_fallback,
        "ai_identity_detected_repos_advanced": len(repos_with_identity),
        "tool_advanced_flags": True,
        "advanced_flags": {
            "syft": "--override-default-catalogers all",
            "trivy": "--scanners vuln,misconfig,secret,license --list-all-pkgs",
            "cdxgen": "--deep (auto language)",
            "pip-audit": "n/a (manifest-only; see online-mode sensitivity)",
        },
        "versions": versions,
        "emitted_types_union": {t: dict(agg[t]) for t in agg},
        "identity_category_hits": identity_hits,
        "ground_truth_identity_repos": {
            k: GT["class_summary"][k]["ground_truth_repos"] for k in IDENTITY
        },
    }
    (OUT / "advanced_summary.json").write_text(json.dumps(summary, indent=2))
    (OUT / "per_repo.json").write_text(json.dumps(per_repo, indent=2))
    print("\n=== SUMMARY ===")
    print(json.dumps({k: summary[k] for k in
                      ("tool_run_ok", "emitted_types_union", "identity_category_hits",
                       "ground_truth_identity_repos")}, indent=2))


if __name__ == "__main__":
    main()
