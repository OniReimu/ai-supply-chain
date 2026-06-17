#!/usr/bin/env python3
"""Build a reproducible Tier-A GitHub candidate pool from query specs."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import github_hf_crawler as gh


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def sanitize_name(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in name)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a deduplicated GitHub candidate pool from query specs")
    parser.add_argument("--spec-file", required=True, help="JSON file with query specs")
    parser.add_argument("--output-dir", required=True, help="Directory for raw query outputs and summaries")
    parser.add_argument("--merged-output", required=True, help="Path for the deduplicated merged candidate pool JSONL")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse existing raw query result files when present instead of re-querying GitHub",
    )
    parser.add_argument(
        "--force-refresh",
        action="store_true",
        help="Ignore existing raw query result files and fetch every query again",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    spec_file = Path(args.spec_file)
    output_dir = Path(args.output_dir)
    raw_dir = output_dir / "raw_query_results"
    merged_output = Path(args.merged_output)

    spec = read_json(spec_file)
    queries: list[dict[str, Any]] = spec["queries"]
    collected_at = datetime.now(timezone.utc).isoformat()

    deduped: dict[str, dict[str, Any]] = {}
    query_summary: list[dict[str, Any]] = []
    overlap_counter: Counter[str] = Counter()
    stratum_counter: Counter[str] = Counter()
    per_repo_strata: defaultdict[str, set[str]] = defaultdict(set)
    per_repo_queries: defaultdict[str, set[str]] = defaultdict(set)

    for query_spec in queries:
        name = query_spec["name"]
        stratum = query_spec["stratum"]
        raw_path = raw_dir / f"{sanitize_name(name)}.jsonl"
        used_cache = False
        if args.resume and not args.force_refresh and raw_path.exists():
            rows = read_jsonl(raw_path)
            used_cache = True
        else:
            rows = gh.search_github(
                query=query_spec["query"],
                per_page=query_spec.get("per_page", 100),
                pages=query_spec.get("pages", 5),
                sort=query_spec.get("sort", "stars"),
                order=query_spec.get("order", "desc"),
            )

        raw_rows: list[dict[str, Any]] = []
        for row in rows:
            row = dict(row)
            row.setdefault("query_name", name)
            row.setdefault("stratum", stratum)
            row.setdefault("query_string", query_spec["query"])
            row.setdefault("collected_at", collected_at)
            raw_rows.append(row)

            full_name = row["full_name"]
            per_repo_queries[full_name].add(name)
            per_repo_strata[full_name].add(stratum)
            if full_name in deduped:
                overlap_counter[full_name] += 1
                continue
            deduped[full_name] = {
                **row,
                "source_queries": [name],
                "source_strata": [stratum],
            }

        for full_name, merged in deduped.items():
            if full_name in per_repo_queries:
                merged["source_queries"] = sorted(per_repo_queries[full_name])
                merged["source_query_count"] = len(per_repo_queries[full_name])
                merged["source_strata"] = sorted(per_repo_strata[full_name])
                merged["source_stratum_count"] = len(per_repo_strata[full_name])

        write_jsonl(raw_path, raw_rows)
        query_summary.append(
            {
                "name": name,
                "stratum": stratum,
                "query": query_spec["query"],
                "per_page": query_spec.get("per_page", 100),
                "pages": query_spec.get("pages", 5),
                "raw_result_count": len(raw_rows),
                "raw_output": raw_path.as_posix(),
                "used_cache": used_cache,
            }
        )
        stratum_counter[stratum] += len(raw_rows)

    merged_rows = sorted(
        deduped.values(),
        key=lambda row: (
            -int(row.get("stargazers_count") or 0),
            row["full_name"],
        ),
    )
    write_jsonl(merged_output, merged_rows)

    summary = {
        "collected_at": collected_at,
        "spec_file": spec_file.as_posix(),
        "query_count": len(queries),
        "raw_total_count": sum(item["raw_result_count"] for item in query_summary),
        "deduped_total_count": len(merged_rows),
        "duplicate_hit_count": int(sum(overlap_counter.values())),
        "stratum_raw_counts": dict(sorted(stratum_counter.items())),
        "multi_query_repo_count": sum(1 for row in merged_rows if row.get("source_query_count", 0) > 1),
        "multi_stratum_repo_count": sum(1 for row in merged_rows if row.get("source_stratum_count", 0) > 1),
        "queries": query_summary,
    }
    write_json(output_dir / "candidate_pool_summary.json", summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
