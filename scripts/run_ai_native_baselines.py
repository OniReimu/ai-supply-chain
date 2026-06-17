#!/usr/bin/env python3
"""
Run three AI-native SBOM baselines on Sample-30 (and optionally extended sample)
to defeat the "classic SBOM tools are a strawman" objection for H4 tool-ranking collapse.

Baselines:
  1. hf_metadata_only: parse HF URLs from README, resolve via HF API.
     Models + datasets only (no services/runtime/workflow by design).
  2. card_only: for every model/dataset URL found, fetch HF card, extract declared
     artifacts from `datasets` / `base_model`. Reports only card-declared.
  3. package_plus_card: union of package manifest entries + card_only artifacts.

Ground truth: Tier B extraction (repo_metrics.jsonl) — repo is a GT positive for class
C if Tier B extracted >=1 artifact of class C for that repo.

Output:
  data/ai_native_baselines/results_by_repo.jsonl  (per-repo per-baseline detections)
  data/ai_native_baselines/tool_coverage_summary_ai_native.json  (class-level summary
    merged-ready with existing pip-audit/syft/cdxgen/trivy summary for unified H4 table)

v2 (2026-04-21 post-codex-review):
  - FAIL 5: HF_URL_RE rewritten with explicit alternations for /datasets/ /spaces/ /models
  - FAIL 7: dropped 'evaluation' class from scope (HF cards don't indicate eval artifacts;
    uses_cards != evaluation artifacts); add only classes the baselines can actually produce
  - FAIL 9: HF throttle fixed — 2.0s sleep (30 req/min unauth safe); retry on 429/Retry-After
  - FAIL 10: de-dup card_only + package_plus_card
  - FAIL 12: atomic writes via os.replace
  - WARN 16: urllib.parse.quote on owner/name
  - WARN 17: max body size cap

Usage:
  export HF_TOKEN=...   # optional; unauth limited to ~30 req/min
  python3 scripts/run_ai_native_baselines.py --sample sample30
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TIER_B_METRICS = PROJECT_ROOT / "data" / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
TIER_B_RAW_DIR = PROJECT_ROOT / "data" / "tier_b" / "raw_repos_round12_full"
SAMPLE30_LIST = PROJECT_ROOT / "data" / "tool_baseline_30" / "sample_repos_30.jsonl"
SAMPLE30_REPOS_DIR = PROJECT_ROOT / "data" / "tool_baseline_30" / "repos"
GH_CACHE_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "github_cache"
OUT_DIR = PROJECT_ROOT / "data" / "h4_ai_native_baselines"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# FAIL 5 fix: explicit alternations. Three forms:
#   https://huggingface.co/datasets/{owner}/{name}
#   https://huggingface.co/spaces/{owner}/{name}
#   https://huggingface.co/{owner}/{name}            (model, default)
#   https://huggingface.co/{single}                  (model shortname)
# Trailing refs like /tree/..., /blob/..., /resolve/... are stripped.
# Trailing punctuation handled by lookahead allowing common sentence delimiters.
HF_URL_RE = re.compile(
    r"https?://huggingface\.co/"
    r"(?P<kind>datasets|spaces|models)?"   # optional kind prefix
    r"/?"
    r"(?P<owner_or_id>[A-Za-z0-9][\w\-.]*)"
    r"(?:/(?P<name>[\w\-.]+))?"
    r"(?:/(?:tree|blob|resolve)/[^\s\)\]\">,]*)?"
    r"(?=[\s\)\]\">\.,;!?]|$)"
)

HF_ECOSYSTEM_PACKAGES = {
    "transformers", "datasets", "diffusers", "tokenizers", "accelerate",
    "peft", "trl", "safetensors", "huggingface-hub", "optimum", "sentence-transformers",
    "timm",
}

# FAIL 7: only classes the baselines can actually produce signal for.
# 'evaluation' removed (HF cards don't declare evaluation artifacts; our Tier B
# 'uses_cards' tracks card-observability not evaluation-artifact presence).
CLASSES = ["package", "model", "dataset", "service", "runtime", "workflow"]

# WARN 17: max body size
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB — enough for any reasonable README / card

# Throttle state (FAIL 9): default 2.0s for unauthenticated (~30 req/min).
# With HF_TOKEN drop to 0.1s (~600 req/min, still under 1000/min authenticated cap).
HF_THROTTLE_UNAUTH = 2.0
HF_THROTTLE_AUTH = 0.1


def atomic_write_json(path: Path, obj):
    """FAIL 12 fix: write via tmp + os.replace."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2 if not str(path).endswith(".jsonl") else None)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def atomic_write_jsonl(path: Path, records):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def api_get(url, token=None, accept="application/json", timeout=20):
    """Returns (status, body, headers) with MAX_BODY_BYTES cap."""
    headers = {"Accept": accept, "User-Agent": "ai-supply-chain-baselines/2.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BODY_BYTES + 1)
            if len(body) > MAX_BODY_BYTES:
                return -2, "", dict(r.headers)  # oversized
            return r.status, body.decode("utf-8", errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        body = ""
        try:
            raw = e.read(MAX_BODY_BYTES + 1)
            if len(raw) <= MAX_BODY_BYTES:
                body = raw.decode("utf-8", errors="replace")
        except Exception:
            pass
        return e.code, body, dict(e.headers or {})
    except Exception as e:
        return -1, str(e), {}


def hf_api_get_with_retry(url, token=None, max_retries=3):
    """FAIL 9 fix: honor 429 Retry-After with bounded retries."""
    for attempt in range(max_retries + 1):
        status, body, headers = api_get(url, token=token)
        if status == 429:
            ra = headers.get("Retry-After", headers.get("retry-after", "10"))
            try:
                wait = max(1, int(ra))
            except ValueError:
                wait = 10
            if attempt < max_retries:
                print(f"  HF 429 on {url}; sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
        return status, body, headers
    return status, body, headers


def load_readme(full_name):
    """Prefer fetched GitHub cache; fall back to cloned repo (Sample-30)."""
    key = full_name.replace("/", "__")
    gh_cache = GH_CACHE_DIR / f"{key}.json"
    if gh_cache.exists():
        try:
            with open(gh_cache) as f:
                d = json.load(f)
            if d.get("readme_text"):
                return d["readme_text"]
        except Exception:
            pass  # fall through to local repo
    repo_dir = SAMPLE30_REPOS_DIR / key
    for cand in ("README.md", "README.rst", "README.txt", "README"):
        p = repo_dir / cand
        if p.exists():
            try:
                return p.read_text(encoding="utf-8", errors="replace")[:MAX_BODY_BYTES]
            except Exception:
                pass
    return ""


def load_ground_truth():
    """For each Tier B repo, return per-class presence booleans."""
    gt = {}
    with open(TIER_B_METRICS) as f:
        for line in f:
            r = json.loads(line)
            gt[r["full_name"]] = {
                "package": bool(r.get("uses_packages")),
                "model": bool(r.get("uses_models")),
                "dataset": bool(r.get("uses_datasets")),
                "service": bool(r.get("uses_services")),
                "runtime": bool(r.get("uses_runtime")),
                "workflow": bool(r.get("uses_workflows")),
            }
    return gt


def extract_hf_urls(text):
    """Return list of (kind, owner, name) tuples. kind is 'model'|'dataset'|'space'|'unknown'."""
    out = []
    seen = set()
    for m in HF_URL_RE.finditer(text or ""):
        kind_raw = m.group("kind")
        owner_or_id = m.group("owner_or_id")
        name = m.group("name")

        if kind_raw == "datasets":
            kind = "dataset"
            owner, nm = (owner_or_id, name or "")
        elif kind_raw == "spaces":
            kind = "space"
            owner, nm = (owner_or_id, name or "")
        elif kind_raw == "models":
            kind = "model"
            owner, nm = (owner_or_id, name or "")
        else:
            # No explicit prefix → likely a model; could be shortname with no owner
            kind = "unknown"
            owner, nm = (owner_or_id, name or "")

        # Filter obviously wrong matches
        if owner.lower() in ("docs", "api", "models", "blog", "learn", "join", "pricing", "tasks"):
            continue
        key = (kind, owner, nm)
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def resolve_hf(kind_hint, owner, name, token=None):
    """Query HF API. Returns dict with kind in {model, dataset, space, ambiguous, missing}.

    W6 fix: explicit kind-hint handling; spaces returned as 'space' (not auto-resolved to model/dataset).
    """
    # URL-encode (WARN 16)
    owner_q = urllib.parse.quote(owner, safe="")
    name_q = urllib.parse.quote(name, safe="") if name else ""
    hf_id = f"{owner_q}/{name_q}" if name_q else owner_q

    if kind_hint == "space":
        # Spaces are not in scope for model/dataset SBOM baselines
        return {"kind": "space", "id": f"{owner}/{name}" if name else owner, "card": {}, "tags": []}

    if kind_hint == "dataset":
        status, body, _ = hf_api_get_with_retry(f"https://huggingface.co/api/datasets/{hf_id}", token=token)
        if status == 200:
            try:
                d = json.loads(body)
                return {"kind": "dataset", "id": d.get("id", hf_id), "tags": d.get("tags", []), "card": d.get("cardData", {}) or {}}
            except Exception:
                pass
        return {"kind": "missing", "id": hf_id, "card": {}, "tags": []}

    if kind_hint == "model":
        status, body, _ = hf_api_get_with_retry(f"https://huggingface.co/api/models/{hf_id}", token=token)
        if status == 200:
            try:
                d = json.loads(body)
                return {"kind": "model", "id": d.get("id", hf_id), "tags": d.get("tags", []), "card": d.get("cardData", {}) or {}}
            except Exception:
                pass
        return {"kind": "missing", "id": hf_id, "card": {}, "tags": []}

    # kind_hint == 'unknown': try model THEN dataset, report ambiguous if both exist
    status_m, body_m, _ = hf_api_get_with_retry(f"https://huggingface.co/api/models/{hf_id}", token=token)
    status_d, body_d, _ = hf_api_get_with_retry(f"https://huggingface.co/api/datasets/{hf_id}", token=token)
    model_exists = status_m == 200
    dataset_exists = status_d == 200

    if model_exists and dataset_exists:
        # Genuinely ambiguous — pick model as convention (HF hub favors model namespace)
        # but record ambiguity in result for caller auditing.
        try:
            d = json.loads(body_m)
            return {"kind": "ambiguous-model", "id": d.get("id", hf_id), "tags": d.get("tags", []), "card": d.get("cardData", {}) or {}}
        except Exception:
            return {"kind": "ambiguous-model", "id": hf_id, "card": {}, "tags": []}
    if model_exists:
        try:
            d = json.loads(body_m)
            return {"kind": "model", "id": d.get("id", hf_id), "tags": d.get("tags", []), "card": d.get("cardData", {}) or {}}
        except Exception:
            return {"kind": "missing", "id": hf_id, "card": {}, "tags": []}
    if dataset_exists:
        try:
            d = json.loads(body_d)
            return {"kind": "dataset", "id": d.get("id", hf_id), "tags": d.get("tags", []), "card": d.get("cardData", {}) or {}}
        except Exception:
            return {"kind": "missing", "id": hf_id, "card": {}, "tags": []}
    return {"kind": "missing", "id": hf_id, "card": {}, "tags": []}


def resolve_all_hf_urls(urls, token, cache):
    """Resolve a list of (kind_hint, owner, name) tuples, using cache. Honors throttle."""
    resolved = []
    throttle = HF_THROTTLE_AUTH if token else HF_THROTTLE_UNAUTH
    for key in urls:
        if key in cache:
            resolved.append(cache[key])
            continue
        kind_hint, owner, name = key
        r = resolve_hf(kind_hint, owner, name, token=token)
        cache[key] = r
        resolved.append(r)
        time.sleep(throttle)
    return resolved


def extract_packages_from_repo(full_name):
    """Package detection from Tier B file_signals (requirements + pyproject)."""
    raw_path = TIER_B_RAW_DIR / f"{full_name.replace('/', '__')}.json"
    if not raw_path.exists():
        return set()
    with open(raw_path) as f:
        raw = json.load(f)
    pkgs = set()
    for fs in raw.get("file_signals", []):
        sigs = fs.get("signals", {})
        for p in sigs.get("requirements_packages", []) or []:
            pkgs.add(p.lower())
        for p in sigs.get("pyproject_packages", []) or []:
            pkgs.add(p.lower())
    return pkgs


def compute_all_baselines(full_name, readme_text, resolve_cache, token=None):
    """FAIL 10 fix: compute card resolution ONCE per repo; derive all baselines from it."""
    urls = extract_hf_urls(readme_text)
    resolved = resolve_all_hf_urls(urls, token, resolve_cache)

    # Aggregate resolved artifacts
    hf_meta_models, hf_meta_datasets = set(), set()
    card_models, card_datasets = set(), set()

    for r in resolved:
        kind = r.get("kind", "missing")
        if kind in ("model", "ambiguous-model"):
            hf_meta_models.add(r["id"])
        elif kind == "dataset":
            hf_meta_datasets.add(r["id"])
        # spaces, missing: not counted in hf_meta SBOM

        # Card-declared artifacts (regardless of resolution kind)
        card = r.get("card", {}) or {}
        for ds in (card.get("datasets") or []):
            if isinstance(ds, str):
                card_datasets.add(ds)
        bm = card.get("base_model")
        if isinstance(bm, str):
            card_models.add(bm)
        elif isinstance(bm, list):
            for m in bm:
                if isinstance(m, str):
                    card_models.add(m)

    pkgs = extract_packages_from_repo(full_name)

    hf_metadata_only = {
        "model": hf_meta_models,
        "dataset": hf_meta_datasets,
        "service": set(),
        "runtime": set(),
        "workflow": set(),
        "package": set(),
    }
    card_only = {
        "model": card_models,
        "dataset": card_datasets,
        "service": set(),
        "runtime": set(),
        "workflow": set(),
        "package": set(),
    }
    package_plus_card = {
        "model": card_models,
        "dataset": card_datasets,
        "service": set(),
        "runtime": set(),
        "workflow": set(),
        "package": pkgs,
    }

    return {
        "hf_metadata_only": hf_metadata_only,
        "card_only": card_only,
        "package_plus_card": package_plus_card,
    }, resolved


def evaluate_baseline(results_by_repo, ground_truth, baseline_name):
    summary = {}
    for cls in CLASSES:
        gt_repos = [fn for fn, gt in ground_truth.items() if gt.get(cls) and fn in results_by_repo]
        detected = [fn for fn in gt_repos if results_by_repo[fn][baseline_name].get(cls)]
        summary[cls] = {
            "ground_truth_repos": len(gt_repos),
            f"{baseline_name}_detected_repos": len(detected),
            f"{baseline_name}_recall": round(len(detected) / max(len(gt_repos), 1), 4),
        }
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", choices=["sample30", "typed100"], default="sample30")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--out-suffix", default="", help="Append to output filenames")
    args = ap.parse_args()

    hf_token = os.environ.get("HF_TOKEN")
    if hf_token:
        print(f"Using HF_TOKEN (throttle {HF_THROTTLE_AUTH}s)")
    else:
        print(f"No HF_TOKEN (throttle {HF_THROTTLE_UNAUTH}s, unauth)")

    if args.sample == "sample30":
        sample_repos = []
        with open(SAMPLE30_LIST) as f:
            for line in f:
                r = json.loads(line)
                sample_repos.append(r["full_name"])
    elif args.sample == "typed100":
        # Extended: 100 stratified (25 per AI type) from the H1 validation sample
        import csv
        sample_repos = []
        with open(PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "validation_sample_stratified_100.master.csv") as f:
            for r in csv.DictReader(f):
                sample_repos.append(r["full_name"])
    else:
        raise NotImplementedError(f"Unknown sample: {args.sample}")

    print(f"Sample size: {len(sample_repos)}")

    gt = load_ground_truth()

    results_by_repo = {}
    resolve_cache = {}

    t0 = time.time()
    for i, full_name in enumerate(sample_repos, 1):
        readme = load_readme(full_name)
        if not readme:
            print(f"[{i}/{len(sample_repos)}] {full_name}: NO README (skipping)")
            continue

        baselines, resolved_list = compute_all_baselines(full_name, readme, resolve_cache, token=hf_token)
        results_by_repo[full_name] = {
            name: {k: sorted(v) for k, v in cls_sets.items()}
            for name, cls_sets in baselines.items()
        }
        results_by_repo[full_name]["_resolution_counts"] = {
            "total_urls": len(extract_hf_urls(readme)),
            "resolved_models": sum(1 for r in resolved_list if r.get("kind") in ("model", "ambiguous-model")),
            "resolved_datasets": sum(1 for r in resolved_list if r.get("kind") == "dataset"),
            "spaces": sum(1 for r in resolved_list if r.get("kind") == "space"),
            "missing": sum(1 for r in resolved_list if r.get("kind") == "missing"),
        }

        if i % 5 == 0 or i == len(sample_repos):
            elapsed = time.time() - t0
            print(f"[{i}/{len(sample_repos)}] {full_name} done  elapsed={int(elapsed)}s")

    # Atomic writes (FAIL 12)
    out_path = OUT_DIR / f"results_by_repo{args.out_suffix}.jsonl"
    atomic_write_jsonl(out_path, [{"full_name": fn, **d} for fn, d in results_by_repo.items()])
    print(f"Wrote per-repo results: {out_path}")

    class_summary = {cls: {} for cls in CLASSES}
    for bname in ("hf_metadata_only", "card_only", "package_plus_card"):
        bsummary = evaluate_baseline(results_by_repo, gt, bname)
        for cls, stats in bsummary.items():
            class_summary[cls].update(stats)

    summary_path = OUT_DIR / f"tool_coverage_summary_ai_native{args.out_suffix}.json"
    atomic_write_json(summary_path, {
        "meta": {
            "sample": args.sample,
            "n_repos_evaluated": len(results_by_repo),
            "classes": CLASSES,
            "hf_auth_mode": "authenticated" if hf_token else "unauthenticated",
            "throttle_seconds": HF_THROTTLE_AUTH if hf_token else HF_THROTTLE_UNAUTH,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "class_summary": class_summary,
    })
    print(f"Wrote class-level summary: {summary_path}")

    print("\n=== Class-level recall ===")
    print(f"{'class':<12} {'gt':>4} {'hf_meta':>8} {'card':>6} {'pkg+card':>10}")
    for cls in CLASSES:
        stats = class_summary[cls]
        gt_n = stats.get("ground_truth_repos", 0)
        hf_r = stats.get("hf_metadata_only_recall", 0)
        card_r = stats.get("card_only_recall", 0)
        ppc_r = stats.get("package_plus_card_recall", 0)
        print(f"{cls:<12} {gt_n:>4} {hf_r:>8.3f} {card_r:>6.3f} {ppc_r:>10.3f}")


if __name__ == "__main__":
    main()
