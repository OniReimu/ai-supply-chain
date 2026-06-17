from __future__ import annotations

import argparse
import json
import re
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
RAW_DIR = PROJECT_DIR / "data" / "tier_b" / "raw_repos_round12_full"
OUT_DIR = PROJECT_DIR / "data" / "tier_b" / "governance_deepening"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"
SUMMARY_JSON = OUT_DIR / "summary.json"
DETAILS_JSONL = OUT_DIR / "repo_metrics.jsonl"
TABLE_TEX = TABLE_DIR / "governance_deepening_table.tex"

FROM_PRETRAINED_RE = re.compile(r"from_pretrained\s*\((.*?)\)", re.DOTALL)
LOAD_DATASET_RE = re.compile(r"load_dataset\s*\((.*?)\)", re.DOTALL)
REPRO_PATH_RE = re.compile(
    r"(?:^|/)(?:reproduce(?:\.sh|\.py)?|repro(?:\.sh|\.py)?|eval(?:uation)?(?:\.py|s)?|benchmark(?:s)?|lm-eval|leaderboard)",
    re.IGNORECASE,
)


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def fetch_text(url: str, token: str | None, timeout: float = 10.0, retries: int = 2) -> str | None:
    headers = {"User-Agent": "ai-supply-chain-governance/0.1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as exc:
            if exc.code in {403, 404}:
                return None
            if exc.code in {429, 500, 502, 503, 504} and attempt < retries:
                time.sleep(1.5 * attempt)
                continue
            return None
        except Exception:
            if attempt < retries:
                time.sleep(1.0 * attempt)
                continue
            return None
    return None


def extract_model_governance(content: str) -> tuple[int, int]:
    calls = FROM_PRETRAINED_RE.findall(content)
    total = len(calls)
    pinned = 0
    for args in calls:
        arg_text = args.lower()
        if "revision=" in arg_text or "commit_hash=" in arg_text:
            pinned += 1
    return total, pinned


def extract_dataset_governance(content: str) -> tuple[int, int, int]:
    calls = LOAD_DATASET_RE.findall(content)
    total = len(calls)
    with_split = 0
    with_revision = 0
    for args in calls:
        arg_text = args.lower()
        if "split=" in arg_text:
            with_split += 1
        if "revision=" in arg_text:
            with_revision += 1
    return total, with_split, with_revision


def summarize(rows: list[dict]) -> dict:
    n = len(rows)
    repos_with_model_calls = sum(1 for r in rows if r["model_calls_total"] > 0)
    repos_with_model_pinning = sum(1 for r in rows if r["model_calls_pinned"] > 0)
    repos_with_dataset_calls = sum(1 for r in rows if r["dataset_calls_total"] > 0)
    repos_with_dataset_split = sum(1 for r in rows if r["dataset_calls_split"] > 0)
    repos_with_dataset_revision = sum(1 for r in rows if r["dataset_calls_revision"] > 0)
    repos_with_repro_files = sum(1 for r in rows if r["has_repro_eval_script"])

    model_calls_total = sum(r["model_calls_total"] for r in rows)
    model_calls_pinned = sum(r["model_calls_pinned"] for r in rows)
    dataset_calls_total = sum(r["dataset_calls_total"] for r in rows)
    dataset_calls_split = sum(r["dataset_calls_split"] for r in rows)
    dataset_calls_revision = sum(r["dataset_calls_revision"] for r in rows)

    def pct(x: int, d: int) -> float:
        return (x / d) if d else 0.0

    return {
        "repos_total": n,
        "repos_with_model_calls": repos_with_model_calls,
        "repos_with_model_pinning": repos_with_model_pinning,
        "repos_with_dataset_calls": repos_with_dataset_calls,
        "repos_with_dataset_split": repos_with_dataset_split,
        "repos_with_dataset_revision": repos_with_dataset_revision,
        "repos_with_repro_eval_script": repos_with_repro_files,
        "model_calls_total": model_calls_total,
        "model_calls_pinned": model_calls_pinned,
        "dataset_calls_total": dataset_calls_total,
        "dataset_calls_split": dataset_calls_split,
        "dataset_calls_revision": dataset_calls_revision,
        "rates": {
            "repo_model_pinning_given_model_calls": pct(repos_with_model_pinning, repos_with_model_calls),
            "repo_dataset_split_given_dataset_calls": pct(repos_with_dataset_split, repos_with_dataset_calls),
            "repo_dataset_revision_given_dataset_calls": pct(repos_with_dataset_revision, repos_with_dataset_calls),
            "call_model_pinning": pct(model_calls_pinned, model_calls_total),
            "call_dataset_split": pct(dataset_calls_split, dataset_calls_total),
            "call_dataset_revision": pct(dataset_calls_revision, dataset_calls_total),
            "repo_repro_eval_script": pct(repos_with_repro_files, n),
        },
    }


def write_table(summary: dict) -> None:
    r = summary["rates"]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Governance deepening metrics on Tier~B source-level scans ($n=1000$ repositories).}",
        r"\label{tab:governance-deepening}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{p{5.7cm}rr}",
        r"\toprule",
        r"Metric & Count & Rate \\",
        r"\midrule",
        (
            f"Repos with model calls / with explicit model revision pinning & "
            f"{summary['repos_with_model_pinning']}/{summary['repos_with_model_calls']} & "
            f"{r['repo_model_pinning_given_model_calls']:.3f} \\\\"
        ),
        (
            f"Repos with dataset calls / with explicit split argument & "
            f"{summary['repos_with_dataset_split']}/{summary['repos_with_dataset_calls']} & "
            f"{r['repo_dataset_split_given_dataset_calls']:.3f} \\\\"
        ),
        (
            f"Repos with dataset calls / with explicit revision argument & "
            f"{summary['repos_with_dataset_revision']}/{summary['repos_with_dataset_calls']} & "
            f"{r['repo_dataset_revision_given_dataset_calls']:.3f} \\\\"
        ),
        (
            f"Model calls with revision pinning & "
            f"{summary['model_calls_pinned']}/{summary['model_calls_total']} & "
            f"{r['call_model_pinning']:.3f} \\\\"
        ),
        (
            f"Dataset calls with split / revision arguments & "
            f"{summary['dataset_calls_split'] + summary['dataset_calls_revision']}/{summary['dataset_calls_total']} & "
            f"{(summary['dataset_calls_split'] + summary['dataset_calls_revision']) / summary['dataset_calls_total']:.3f} \\\\"
            if summary["dataset_calls_total"] > 0
            else r"Dataset calls with split / revision arguments & 0/0 & 0.000 \\"
        ),
        (
            f"Repos with reproducibility/eval scripts & "
            f"{summary['repos_with_repro_eval_script']}/{summary['repos_total']} & "
            f"{r['repo_repro_eval_script']:.3f} \\\\"
        ),
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ]
    TABLE_TEX.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Governance deepening metrics for Tier-B.")
    parser.add_argument("--limit", type=int, default=1000, help="Max repos to analyze")
    parser.add_argument("--sleep", type=float, default=0.12, help="Sleep between HTTP fetches")
    parser.add_argument("--max-files-per-repo", type=int, default=10, help="Cap fetched candidate files per repo")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout seconds")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TABLE_DIR.mkdir(parents=True, exist_ok=True)
    env = load_env(PROJECT_DIR.parent / ".env")
    gh_token = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN")

    raw_files = sorted(RAW_DIR.glob("*.json"))
    if args.limit > 0:
        raw_files = raw_files[: args.limit]

    rows: list[dict] = []
    fetch_cache: dict[tuple[str, str, str], str | None] = {}

    for idx, path in enumerate(raw_files, start=1):
        obj = json.loads(path.read_text(encoding="utf-8"))
        repo = obj.get("repo") or {}
        repo_full_name = repo.get("full_name") or path.stem.replace("__", "/")
        default_branch = repo.get("default_branch") or "main"
        file_signals = obj.get("file_signals") or []
        files_scanned = obj.get("files_scanned") or []

        candidate_paths: set[str] = set()
        for entry in file_signals:
            p = entry.get("path") or ""
            signals = entry.get("signals") or {}
            if (signals.get("model_ids") or signals.get("dataset_ids")) and p:
                candidate_paths.add(p)

        model_total = model_pinned = 0
        dataset_total = dataset_split = dataset_revision = 0

        for rel_path in sorted(candidate_paths)[: max(1, args.max_files_per_repo)]:
            key = (repo_full_name, default_branch, rel_path)
            if key in fetch_cache:
                content = fetch_cache[key]
            else:
                raw_url = f"https://raw.githubusercontent.com/{repo_full_name}/{default_branch}/{rel_path}"
                content = fetch_text(raw_url, token=gh_token, timeout=args.timeout, retries=2)
                fetch_cache[key] = content
                time.sleep(args.sleep)
            if not content:
                continue

            mt, mp = extract_model_governance(content)
            dt, ds, dr = extract_dataset_governance(content)
            model_total += mt
            model_pinned += mp
            dataset_total += dt
            dataset_split += ds
            dataset_revision += dr

        repro_paths = [x.get("path", "") for x in files_scanned if isinstance(x, dict)]
        has_repro = any(REPRO_PATH_RE.search(p or "") for p in repro_paths)

        rows.append(
            {
                "repo_full_name": repo_full_name,
                "model_calls_total": model_total,
                "model_calls_pinned": model_pinned,
                "dataset_calls_total": dataset_total,
                "dataset_calls_split": dataset_split,
                "dataset_calls_revision": dataset_revision,
                "has_repro_eval_script": bool(has_repro),
                "candidate_paths_scanned": len(candidate_paths),
            }
        )
        if idx % 50 == 0:
            print(f"[{idx}/{len(raw_files)}] processed {repo_full_name}", flush=True)

    with DETAILS_JSONL.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    summary = summarize(rows)
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_table(summary)

    print(f"Wrote repo metrics: {DETAILS_JSONL}")
    print(f"Wrote summary: {SUMMARY_JSON}")
    print(f"Wrote table: {TABLE_TEX}")
    print(json.dumps(summary["rates"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
