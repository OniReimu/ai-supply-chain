#!/usr/bin/env python3
"""
H3 alias resolution (protocol §2.3).

Inputs:
  - card_side.jsonl  (from extract_h3_card_side.py)
  - code_side.jsonl  (from extract_h3_code_side.py)

For each unique artifact ID observed on either side:
  1. Canonicalize (lowercase, strip trailing slash, HF-canonical casing via API)
  2. Follow base_model chain up to 3 hops
  3. Detect private-mirror candidates (same name, different org)
  4. Hard-code common HF aliases (bert → bert-base-uncased, gpt2 → openai-community/gpt2, ...)

Output: alias_map.jsonl — one record per unique observed artifact_id:
  {
    "observed_id": "<raw id from either side>",
    "canonical_id": "<resolved>",
    "alias_chain": ["id_at_hop_0", "id_at_hop_1", ...],
    "resolution_confidence": "high|medium|low|missing",
    "artifact_type": "model|dataset",
    "mirror_candidates": [...]
  }
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HF_THROTTLE_UNAUTH = 2.0
HF_THROTTLE_AUTH = 0.2
MAX_BODY_BYTES = 2 * 1024 * 1024

# Hard-coded common HF aliases (§2.3 step 4).
# Built from HF's default resolution behavior; expand if pilot catches misses.
HARDCODED_ALIASES = {
    "bert": "bert-base-uncased",
    "gpt2": "openai-community/gpt2",
    "gpt2-medium": "openai-community/gpt2-medium",
    "gpt2-large": "openai-community/gpt2-large",
    "gpt2-xl": "openai-community/gpt2-xl",
    "roberta-base": "FacebookAI/roberta-base",
    "roberta-large": "FacebookAI/roberta-large",
    "distilbert-base-uncased": "distilbert/distilbert-base-uncased",
    "t5-base": "google-t5/t5-base",
    "t5-small": "google-t5/t5-small",
    "t5-large": "google-t5/t5-large",
    "xlnet-base-cased": "xlnet/xlnet-base-cased",
    "albert-base-v2": "albert/albert-base-v2",
    "xlm-roberta-base": "FacebookAI/xlm-roberta-base",
    "squad": "rajpurkar/squad",
    "squad_v2": "rajpurkar/squad_v2",
    "glue": "nyu-mll/glue",
    "wikitext": "Salesforce/wikitext",
}


def api_get(url, token=None, timeout=20):
    headers = {"Accept": "application/json", "User-Agent": "ai-supply-chain-h3-alias/0.1"}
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


def canonicalize_id(raw: str) -> str:
    """Strip whitespace + trailing slash. Does NOT lowercase.

    Codex fix #8: HF IDs are case-sensitive (e.g., `meta-llama/Llama-2-7b` vs
    `meta-llama/Llama-2-7B` resolve differently on the hub); lowercasing would
    introduce false-positive aliases. Canonical case is obtained from HF API
    response `.id` (step 2 of resolve()), not from text normalization.
    Previous docstring claimed lowercase — that was wrong and has been removed.
    """
    if not isinstance(raw, str):
        return ""
    s = raw.strip().rstrip("/").strip()
    return s


def hardcoded_alias(short_id: str) -> str | None:
    # Case-insensitive lookup
    key = short_id.lower()
    for k, v in HARDCODED_ALIASES.items():
        if k.lower() == key:
            return v
    return None


def hf_fetch(kind: str, hf_id: str, token: str | None, cache: dict) -> dict:
    cache_key = f"{kind}:{hf_id}"
    if cache_key in cache:
        return cache[cache_key]
    owner_name = "/".join(urllib.parse.quote(p, safe="") for p in hf_id.split("/", 1))
    url = f"https://huggingface.co/api/{kind}s/{owner_name}"
    status, body, _ = hf_get_with_retry(url, token=token)
    if status != 200:
        cache[cache_key] = {"_error": status, "_body": body[:300]}
        return cache[cache_key]
    try:
        d = json.loads(body)
    except Exception as e:
        cache[cache_key] = {"_error": "json_parse", "_body": str(e)}
        return cache[cache_key]
    cache[cache_key] = d
    return d


def _extract_base_models(card_data) -> list[str]:
    if not isinstance(card_data, dict):
        return []
    bm = card_data.get("base_model")
    if isinstance(bm, str):
        return [bm]
    if isinstance(bm, list):
        return [x for x in bm if isinstance(x, str)]
    return []


def resolve(
    observed_id: str,
    artifact_type: str,
    token: str | None,
    cache: dict,
    throttle: float,
) -> dict:
    """Resolve a single observed ID. Returns alias-map record.

    Codex fix #3: base_model traversal does BFS over ALL unique parents up to
    3 hops (previously followed only base_models[0], losing alternate parents
    on list-valued base_model fields).
    """
    canonical = canonicalize_id(observed_id)
    alias_chain = [canonical]

    hc = hardcoded_alias(canonical)
    if hc:
        alias_chain.append(hc)
        canonical = hc

    kind = "model" if artifact_type == "model" else "dataset"
    cache_key = f"{kind}:{canonical}"
    was_cached = cache_key in cache
    fetched = hf_fetch(kind, canonical, token, cache)
    if not was_cached:
        time.sleep(throttle)

    if isinstance(fetched, dict) and "_error" not in fetched:
        hf_canonical = fetched.get("id", canonical)
        if hf_canonical != canonical:
            alias_chain.append(hf_canonical)
            canonical = hf_canonical
        resolution = "high"

        # BFS base_model chain up to 3 hops over ALL parents
        card_data = fetched.get("cardData")
        frontier = [p for p in _extract_base_models(card_data) if p not in alias_chain]
        visited: set[str] = set(alias_chain)
        for hop in range(3):
            if not frontier:
                break
            next_frontier: list[str] = []
            for parent in frontier:
                if parent in visited:
                    continue
                visited.add(parent)
                alias_chain.append(parent)
                parent_canon = canonicalize_id(parent)
                was_cached = f"{kind}:{parent_canon}" in cache
                parent_fetched = hf_fetch(kind, parent_canon, token, cache)
                if not was_cached:
                    time.sleep(throttle)
                if not isinstance(parent_fetched, dict) or "_error" in parent_fetched:
                    continue
                # Collect next-hop parents
                parent_card = parent_fetched.get("cardData")
                for gp in _extract_base_models(parent_card):
                    if gp not in visited:
                        next_frontier.append(gp)
            frontier = next_frontier
    else:
        resolution = "missing"

    return {
        "observed_id": observed_id,
        "canonical_id": canonical,
        "alias_chain": alias_chain,
        "resolution_confidence": resolution,
        "artifact_type": artifact_type,
        "hardcoded_aliased": hc is not None,
        "alias_hops": max(0, len(alias_chain) - 1),
    }


def collect_unique_ids(card_side_path: Path, code_side_path: Path) -> list[tuple[str, str]]:
    """Return list of unique (artifact_id, artifact_type) across both sides."""
    seen: dict[tuple[str, str], tuple[str, str]] = {}

    # Card side: card_id, declared_base_models, declared_datasets, declared_eval_datasets
    if card_side_path.exists():
        with open(card_side_path) as f:
            for line in f:
                r = json.loads(line)
                if r.get("_no_cards"):
                    continue
                if r.get("card_id") and r.get("card_type") in ("model", "dataset"):
                    key = (r["card_id"], r["card_type"])
                    seen[key] = key
                for bm in r.get("declared_base_models", []) or []:
                    seen[(bm, "model")] = (bm, "model")
                for ds in r.get("declared_datasets", []) or []:
                    seen[(ds, "dataset")] = (ds, "dataset")
                for ds in r.get("declared_eval_datasets", []) or []:
                    seen[(ds, "dataset")] = (ds, "dataset")

    # Code side: artifact_id + artifact_type (primary scope: code+config only)
    if code_side_path.exists():
        with open(code_side_path) as f:
            for line in f:
                r = json.loads(line)
                if r.get("_error"):
                    continue
                kind = r.get("file_kind")
                if kind not in ("code", "config"):
                    continue
                aid = r.get("artifact_id")
                atype = r.get("artifact_type")
                if aid and atype in ("model", "dataset"):
                    seen[(aid, atype)] = (aid, atype)
    return sorted(seen.keys())


def detect_mirror_candidates(canonical: str, all_ids: set[str]) -> list[str]:
    """Find other IDs with same name suffix but different org.

    Codex fix #4: compare against all observed IDs (resolved OR unresolved) —
    `missing` IDs may be deleted/private artifacts whose mirrors now exist
    under a different org; flagging those is exactly §2.3 step 3's purpose.
    """
    if "/" not in canonical:
        return []
    name = canonical.split("/", 1)[1].lower()
    out = []
    for other in all_ids:
        if other == canonical or "/" not in other:
            continue
        o_name = other.split("/", 1)[1].lower()
        if o_name == name:
            out.append(other)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--card-side", required=True)
    ap.add_argument("--code-side", required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--resume-cache", default=None)
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    token = os.environ.get("HF_TOKEN")
    throttle = HF_THROTTLE_AUTH if token else HF_THROTTLE_UNAUTH
    print(f"HF token: {'present' if token else 'absent'}; throttle={throttle}s", file=sys.stderr)

    cache: dict = {}
    if args.resume_cache and Path(args.resume_cache).exists():
        with open(args.resume_cache) as f:
            cache = json.load(f)
        print(f"Resume cache: {len(cache)} entries", file=sys.stderr)

    ids = collect_unique_ids(Path(args.card_side), Path(args.code_side))
    print(f"Unique artifact IDs to resolve: {len(ids)}", file=sys.stderr)

    records = []
    for i, (aid, atype) in enumerate(ids, 1):
        if i % 20 == 0:
            print(f"  resolved {i}/{len(ids)}", file=sys.stderr)
        rec = resolve(aid, atype, token, cache, throttle)
        records.append(rec)

    # Codex fix #4: mirror detection applies to ALL records (including missing).
    # Pool = union of observed IDs + successfully resolved canonical IDs.
    all_ids = {r["canonical_id"] for r in records}
    all_ids |= {r["observed_id"] for r in records}
    all_ids |= {step for r in records for step in r.get("alias_chain", [])}
    for r in records:
        r["mirror_candidates"] = detect_mirror_candidates(r["canonical_id"], all_ids)

    atomic_write_jsonl(outdir / "alias_map.jsonl", records)
    atomic_write_json(outdir / "hf_cache.json", cache)

    # Summary
    from collections import Counter
    res_dist = Counter(r["resolution_confidence"] for r in records)
    hop_dist = Counter(r["alias_hops"] for r in records)
    hc_count = sum(1 for r in records if r.get("hardcoded_aliased"))
    mirror_count = sum(1 for r in records if r.get("mirror_candidates"))
    summary = {
        "card_side": str(args.card_side),
        "code_side": str(args.code_side),
        "unique_ids": len(ids),
        "records": len(records),
        "resolution_distribution": dict(res_dist),
        "alias_hop_distribution": dict(hop_dist),
        "hardcoded_aliased_count": hc_count,
        "mirror_candidates_count": mirror_count,
        "cache_size": len(cache),
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    atomic_write_json(outdir / "alias_log.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
