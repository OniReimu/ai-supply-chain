#!/usr/bin/env python3
"""Build a supplementary GitHub repository candidate pool from Firecrawl search."""

from __future__ import annotations

import argparse
import json
import subprocess
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import github_hf_crawler as gh


GITHUB_NETLOC = "github.com"
GITHUB_RESERVED_ROOTS = {
    "about",
    "apps",
    "blog",
    "collections",
    "contact",
    "customers",
    "enterprise",
    "events",
    "explore",
    "features",
    "issues",
    "login",
    "marketplace",
    "new",
    "notifications",
    "orgs",
    "organizations",
    "pricing",
    "pulls",
    "readme",
    "search",
    "security",
    "sessions",
    "settings",
    "signup",
    "site",
    "sponsors",
    "teams",
    "topics",
    "trending",
}
REPO_SUBPAGE_MARKERS = {
    "blob",
    "tree",
    "issues",
    "issue",
    "pull",
    "pulls",
    "commit",
    "commits",
    "releases",
    "wiki",
    "actions",
    "security",
    "packages",
    "tags",
    "branches",
    "compare",
    "discussions",
    "stargazers",
    "watchers",
    "network",
    "forks",
}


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


def sanitize_name(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in name)


def normalize_github_repo(url: str) -> tuple[str, str] | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.netloc.lower() != GITHUB_NETLOC:
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if owner.lower() in GITHUB_RESERVED_ROOTS:
        return None
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    path_type = "repo_root"
    if len(parts) > 2:
        marker = parts[2].lower()
        if marker in REPO_SUBPAGE_MARKERS:
            path_type = "repo_subpage"
        else:
            path_type = "other_repo_path"
    return f"{owner}/{repo}", path_type


def run_firecrawl_search(query: str, limit: int, output_path: Path) -> dict[str, Any]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "firecrawl",
        "search",
        query,
        "--categories",
        "github",
        "--limit",
        str(limit),
        "--json",
        "-o",
        output_path.as_posix(),
    ]
    subprocess.run(cmd, check=True)
    return read_json(output_path)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a Firecrawl-based supplementary candidate pool")
    parser.add_argument("--spec-file", required=True, help="JSON file with Firecrawl query specs")
    parser.add_argument("--output-dir", required=True, help="Directory for raw query outputs and summaries")
    parser.add_argument("--merged-output", required=True, help="Path for the merged candidate pool JSONL")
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

    gh_client = gh.build_github_client()
    merged: dict[str, dict[str, Any]] = {}
    per_repo_queries: defaultdict[str, set[str]] = defaultdict(set)
    per_repo_strata: defaultdict[str, set[str]] = defaultdict(set)
    query_summary: list[dict[str, Any]] = []
    path_type_counter: Counter[str] = Counter()
    skipped_repos: list[dict[str, str]] = []

    for query_spec in queries:
        name = query_spec["name"]
        stratum = query_spec["stratum"]
        limit = query_spec.get("limit", 20)
        raw_path = raw_dir / f"{sanitize_name(name)}.json"
        payload = run_firecrawl_search(query_spec["query"], limit, raw_path)
        web_items = payload.get("data", {}).get("web", [])

        normalized_hits: list[dict[str, Any]] = []
        for item in web_items:
            url = item.get("url")
            if not url:
                continue
            normalized = normalize_github_repo(url)
            if not normalized:
                continue
            full_name, path_type = normalized
            path_type_counter[path_type] += 1
            per_repo_queries[full_name].add(name)
            per_repo_strata[full_name].add(stratum)
            normalized_hits.append(
                {
                    "full_name": full_name,
                    "path_type": path_type,
                    "query_name": name,
                    "stratum": stratum,
                    "query_string": query_spec["query"],
                    "firecrawl_title": item.get("title"),
                    "firecrawl_description": item.get("description"),
                    "firecrawl_url": url,
                    "firecrawl_position": item.get("position"),
                }
            )

        query_summary.append(
            {
                "name": name,
                "stratum": stratum,
                "query": query_spec["query"],
                "limit": limit,
                "raw_result_count": len(web_items),
                "normalized_repo_hit_count": len(normalized_hits),
                "raw_output": raw_path.as_posix(),
            }
        )

    for full_name in sorted(per_repo_queries):
        try:
            repo_meta = gh_client.get_json(f"/repos/{full_name}")
        except RuntimeError as exc:
            skipped_repos.append({"full_name": full_name, "reason": str(exc)})
            continue
        merged[full_name] = {
            "full_name": repo_meta["full_name"],
            "html_url": repo_meta["html_url"],
            "description": repo_meta.get("description"),
            "language": repo_meta.get("language"),
            "topics": repo_meta.get("topics", []),
            "default_branch": repo_meta.get("default_branch"),
            "stargazers_count": repo_meta.get("stargazers_count"),
            "forks_count": repo_meta.get("forks_count"),
            "open_issues_count": repo_meta.get("open_issues_count"),
            "created_at": repo_meta.get("created_at"),
            "updated_at": repo_meta.get("updated_at"),
            "pushed_at": repo_meta.get("pushed_at"),
            "source_queries": sorted(per_repo_queries[full_name]),
            "source_query_count": len(per_repo_queries[full_name]),
            "source_strata": sorted(per_repo_strata[full_name]),
            "source_stratum_count": len(per_repo_strata[full_name]),
            "collection_backend": "firecrawl_search",
            "collected_at": collected_at,
        }

    merged_rows = sorted(
        merged.values(),
        key=lambda row: (-int(row.get("stargazers_count") or 0), row["full_name"]),
    )
    write_jsonl(merged_output, merged_rows)
    write_json(
        output_dir / "candidate_pool_summary.json",
        {
            "collected_at": collected_at,
            "spec_file": spec_file.as_posix(),
            "query_count": len(queries),
            "deduped_total_count": len(merged_rows),
            "skipped_repo_count": len(skipped_repos),
            "path_type_counts": dict(sorted(path_type_counter.items())),
            "queries": query_summary,
            "skipped_repos": skipped_repos,
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
