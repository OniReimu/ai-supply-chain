#!/usr/bin/env python3
"""
H3 card-side extraction (protocol §2.1).

For each repo × card in the sample, extract:
  - declared_datasets         (YAML frontmatter `datasets` list)
  - declared_base_models      (YAML frontmatter `base_model`, list or single)
  - declared_eval_datasets    (model-index dataset.name entries)
  - pipeline_tag              (model-index or top-level)
  - library_name              (transformers, diffusers, ...)
  - license                   (record for Discussion; not H3-gating)
  - card_last_modified        (HF API commits endpoint / repo_info -> lastModified)

Inputs:
  data/tier_b/derived_round12_full/artifact_card_edges.jsonl
  data/h3_card_code_divergence/pilot/sample_10.csv   (or full/sample_91.csv)

Output:
  <outdir>/card_side.jsonl
  <outdir>/hf_cache.json
  <outdir>/extract_log.json
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CARD_EDGES = PROJECT_ROOT / "data" / "tier_b" / "derived_round12_full" / "artifact_card_edges.jsonl"

HF_THROTTLE_UNAUTH = 2.0
HF_THROTTLE_AUTH = 0.2  # conservative: 300/min, well under HF auth 1000/min cap
MAX_BODY_BYTES = 2 * 1024 * 1024


def api_get(url, token=None, timeout=20):
    headers = {"Accept": "application/json", "User-Agent": "ai-supply-chain-h3/0.1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BODY_BYTES + 1)
            if len(body) > MAX_BODY_BYTES:
                return -2, "", dict(r.headers)
            return r.status, body.decode("utf-8", errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(MAX_BODY_BYTES + 1).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return e.code, body, dict(e.headers or {})
    except Exception as e:
        return -1, str(e), {}


def hf_get_with_retry(url, token=None, max_retries=3):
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


def atomic_write_jsonl(path: Path, records):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_sample(path: Path):
    rows = []
    with open(path) as f:
        for row in csv.DictReader(f):
            rows.append({"full_name": row["full_name"], "type": row.get("type", "")})
    return rows


def load_card_edges_for_repos(repos: set[str]):
    """Return dict[repo_full_name] -> list of (source_type, source_id) unique cards."""
    per_repo = defaultdict(set)
    with open(CARD_EDGES) as f:
        for line in f:
            e = json.loads(line)
            repo = e.get("repo_full_name")
            if repo not in repos:
                continue
            src_type = e.get("source_type")
            src_id = e.get("source_id")
            if src_type in ("model", "dataset") and src_id:
                per_repo[repo].add((src_type, src_id))
    return {k: sorted(v) for k, v in per_repo.items()}


def fetch_hf_card(kind: str, hf_id: str, token: str | None, cache: dict):
    """Query HF API for model or dataset; cache results. Returns dict or None."""
    key = f"{kind}:{hf_id}"
    if key in cache:
        return cache[key]
    owner_name = "/".join(urllib.parse.quote(p, safe="") for p in hf_id.split("/", 1))
    url = f"https://huggingface.co/api/{kind}s/{owner_name}"
    status, body, _ = hf_get_with_retry(url, token=token)
    if status != 200:
        cache[key] = {"_error": status, "_body": body[:500]}
        return cache[key]
    try:
        d = json.loads(body)
    except Exception as e:
        cache[key] = {"_error": "json_parse", "_body": str(e)}
        return cache[key]
    cache[key] = d
    return d


def extract_card_fields(hf_data: dict) -> dict:
    """Pull §2.1 fields out of HF API response."""
    if not isinstance(hf_data, dict) or "_error" in hf_data:
        return {
            "_resolution_status": "error",
            "_resolution_detail": hf_data.get("_error") if isinstance(hf_data, dict) else "unknown",
            "declared_datasets": [],
            "declared_base_models": [],
            "declared_eval_datasets": [],
            "pipeline_tag": None,
            "library_name": None,
            "license": None,
            "card_last_modified": None,
        }

    # Codex fix #5: coerce non-dict cardData to {} (avoids AttributeError on malformed cards)
    card_data = hf_data.get("cardData")
    if not isinstance(card_data, dict):
        card_data = {}
    # Codex fix #9: `tags` stays in cache / not persisted to card_side.jsonl output.
    tags = hf_data.get("tags") or []

    declared_datasets = []
    ds = card_data.get("datasets")
    if isinstance(ds, str):
        declared_datasets = [ds]
    elif isinstance(ds, list):
        declared_datasets = [x for x in ds if isinstance(x, str)]

    declared_base_models = []
    bm = card_data.get("base_model")
    if isinstance(bm, str):
        declared_base_models = [bm]
    elif isinstance(bm, list):
        declared_base_models = [x for x in bm if isinstance(x, str)]

    declared_eval_datasets = []
    mi = card_data.get("model-index")
    if isinstance(mi, list):
        for entry in mi:
            if not isinstance(entry, dict):
                continue
            results = entry.get("results")
            if not isinstance(results, list):
                continue
            for r in results:
                # Codex fix #6: guard results[*] + dataset shape before attribute access
                if not isinstance(r, dict):
                    continue
                ds_obj = r.get("dataset")
                if not isinstance(ds_obj, dict):
                    continue
                name = ds_obj.get("name") or ds_obj.get("type")
                if isinstance(name, str):
                    declared_eval_datasets.append(name)

    pipeline_tag = hf_data.get("pipeline_tag") or card_data.get("pipeline_tag")
    library_name = hf_data.get("library_name") or card_data.get("library_name")
    license_ = card_data.get("license")

    # lastModified: top-level HF API field on model/dataset repo_info
    card_last_modified = hf_data.get("lastModified") or hf_data.get("last_modified")

    # Codex fix #9: `tags` removed from output (HF-API-specific leak; kept in hf_cache.json only)
    return {
        "_resolution_status": "ok",
        "declared_datasets": sorted(set(declared_datasets)),
        "declared_base_models": sorted(set(declared_base_models)),
        "declared_eval_datasets": sorted(set(declared_eval_datasets)),
        "pipeline_tag": pipeline_tag,
        "library_name": library_name,
        "license": license_,
        "card_last_modified": card_last_modified,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True, help="CSV with full_name column")
    ap.add_argument("--outdir", required=True, help="output directory")
    ap.add_argument("--resume-cache", default=None, help="existing hf_cache.json to resume from")
    args = ap.parse_args()

    sample_path = Path(args.sample)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    token = os.environ.get("HF_TOKEN")
    throttle = HF_THROTTLE_AUTH if token else HF_THROTTLE_UNAUTH
    print(f"HF token: {'present' if token else 'absent'}; throttle={throttle}s", file=sys.stderr)

    sample = load_sample(sample_path)
    repos = {r["full_name"] for r in sample}
    print(f"Sample: {len(sample)} repos", file=sys.stderr)

    cards_per_repo = load_card_edges_for_repos(repos)
    total_cards = sum(len(v) for v in cards_per_repo.values())
    print(f"Total unique (repo, card) pairs to fetch: {total_cards}", file=sys.stderr)

    cache = {}
    cache_path = outdir / "hf_cache.json"
    if args.resume_cache and Path(args.resume_cache).exists():
        with open(args.resume_cache) as f:
            cache = json.load(f)
        print(f"Loaded cache: {len(cache)} entries", file=sys.stderr)

    records = []
    fetched_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    processed = 0
    cache_hits = 0
    for repo_row in sample:
        repo = repo_row["full_name"]
        repo_type = repo_row["type"]
        cards = cards_per_repo.get(repo, [])
        if not cards:
            records.append({
                "repo_full_name": repo,
                "repo_type": repo_type,
                "card_owner": None,
                "card_id": None,
                "card_type": None,
                "_no_cards": True,
                "card_fetched_at": fetched_at,
            })
            continue
        for card_type, card_id in cards:
            cache_key = f"{card_type}:{card_id}"
            if cache_key in cache:
                hf_data = cache[cache_key]
                cache_hits += 1
            else:
                hf_data = fetch_hf_card(card_type, card_id, token, cache)
                processed += 1
                time.sleep(throttle)
            owner = card_id.split("/", 1)[0] if "/" in card_id else None
            fields = extract_card_fields(hf_data)
            rec = {
                "repo_full_name": repo,
                "repo_type": repo_type,
                "card_owner": owner,
                "card_id": card_id,
                "card_type": card_type,
                **fields,
                "card_fetched_at": fetched_at,
            }
            records.append(rec)

    atomic_write_jsonl(outdir / "card_side.jsonl", records)
    atomic_write_json(cache_path, cache)

    # Summary log
    err_count = sum(1 for r in records if r.get("_resolution_status") == "error")
    ok_count = sum(1 for r in records if r.get("_resolution_status") == "ok")
    with_timestamp = sum(1 for r in records if r.get("card_last_modified"))
    no_cards = sum(1 for r in records if r.get("_no_cards"))
    summary = {
        "sample": str(sample_path),
        "outdir": str(outdir),
        "run_at": fetched_at,
        "repo_count": len(sample),
        "card_records": len(records),
        "hf_fetches": processed,
        "cache_hits": cache_hits,
        "resolution_ok": ok_count,
        "resolution_error": err_count,
        "cards_with_timestamp": with_timestamp,
        "repos_with_no_cards_in_edges": no_cards,
    }
    atomic_write_json(outdir / "extract_log.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
