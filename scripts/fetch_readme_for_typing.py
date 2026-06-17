#!/usr/bin/env python3
"""
Fetch README + root-dir listing for all Tier B repos for H1 repo-typing.

v2 (2026-04-21 post-codex-review):
  - FAIL 1: honor 429 + Retry-After + primary rate-limit sleep-until-reset
  - FAIL 11: atomic cache writes (tmp + os.replace); validate JSON on load
  - FAIL 14: retryable transport failures NOT cached as terminal; transient errors retried
  - WARN 2: use application/vnd.github.raw (documented media type for /readme)
  - WARN 16: URL-encode owner/name
  - WARN 17: cap response body size

Usage:
    GITHUB_TOKEN=xxx python3 scripts/fetch_readme_for_typing.py
    # or: export from vibe_paper/.env

Cache: data/repo_typing_v1/github_cache/{owner}__{name}.json
Resume: corrupted / transient-error entries are retried on next run.
"""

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
CACHE_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "github_cache"

# WARN 17: response body cap
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB

# Retry policy (FAIL 1, FAIL 14)
MAX_RETRIES = 3
RETRYABLE_HTTP = {429, 500, 502, 503, 504}
TRANSIENT_STATUS = {-1}  # network exception
TERMINAL_STATUS = {200, 204, 301, 302, 401, 403, 404}  # cache final

# Rate-limit safety margin
RATE_LIMIT_MIN_REMAINING = 100  # sleep until reset if below


def atomic_write_json(path: Path, obj):
    """FAIL 11 fix: write via tmp + os.replace so partial writes don't leave corrupt files."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_cache_entry(path: Path):
    """Return dict if cache entry is valid; None if missing or corrupt (to be retried)."""
    if not path.exists():
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        # corrupt file — delete and retry
        try:
            path.unlink()
        except Exception:
            pass
        return None


def api(url, token, accept="application/vnd.github+json", timeout=30):
    """Returns (status, headers_dict, body_str). Body capped at MAX_BODY_BYTES."""
    # Note: url is already composed by caller with URL-encoded components
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "User-Agent": "ai-supply-chain-typing/2.0",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            headers = dict(r.headers)
            raw = r.read(MAX_BODY_BYTES + 1)
            if len(raw) > MAX_BODY_BYTES:
                return -2, headers, ""  # oversized
            body = raw.decode("utf-8", errors="replace")
            return r.status, headers, body
    except urllib.error.HTTPError as e:
        headers = dict(e.headers) if e.headers else {}
        body = ""
        try:
            raw = e.read(MAX_BODY_BYTES + 1) if hasattr(e, "read") else b""
            if len(raw) <= MAX_BODY_BYTES:
                body = raw.decode("utf-8", errors="replace")
        except Exception:
            pass
        return e.code, headers, body
    except Exception as e:
        return -1, {}, str(e)


def api_with_retry(url, token, accept="application/vnd.github+json"):
    """FAIL 1 + FAIL 14 fix: retry on 429/5xx/network; honor Retry-After; sleep-until-reset on primary exhaustion."""
    for attempt in range(MAX_RETRIES + 1):
        status, headers, body = api(url, token, accept=accept)

        # Primary rate-limit exhaustion
        try:
            remain = int(headers.get("x-ratelimit-remaining", headers.get("X-RateLimit-Remaining", "5000")))
        except ValueError:
            remain = 5000
        try:
            reset = int(headers.get("x-ratelimit-reset", headers.get("X-RateLimit-Reset", "0")))
        except ValueError:
            reset = 0

        if status in RETRYABLE_HTTP or status in TRANSIENT_STATUS:
            if attempt >= MAX_RETRIES:
                return status, headers, body, False  # retryable=False after exhausted
            # Figure out wait time
            ra = headers.get("retry-after", headers.get("Retry-After"))
            wait = None
            if ra:
                try:
                    wait = int(ra)
                except ValueError:
                    wait = 10
            elif status == 429 or (status == 403 and "rate limit" in body.lower()):
                # Secondary limit; use reset header
                wait = max(5, reset - int(time.time()) + 2) if reset else 30
            else:
                wait = min(60, 2 ** attempt * 5)  # exponential backoff
            print(f"  retry {attempt+1}/{MAX_RETRIES}  status={status}  sleeping {wait}s  url={url[-80:]}", file=sys.stderr)
            time.sleep(wait)
            continue

        # Also proactively sleep if approaching primary exhaustion
        if remain < RATE_LIMIT_MIN_REMAINING:
            wait = max(0, reset - int(time.time())) + 5
            print(f"  primary rate-limit low ({remain}); sleeping {wait}s until reset", file=sys.stderr)
            time.sleep(wait)

        # status is terminal (success or terminal error)
        return status, headers, body, True
    # should not reach
    return status, headers, body, False


def fetch_one(owner, name, token):
    """Fetch README + root-contents for owner/name.

    Returns (result_dict, terminal_flag):
      terminal_flag=True  -> safe to cache
      terminal_flag=False -> transient failure; caller should NOT cache
    """
    owner_q = urllib.parse.quote(owner, safe="")
    name_q = urllib.parse.quote(name, safe="")

    out = {
        "full_name": f"{owner}/{name}",
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "script_version": "v2",
    }
    all_terminal = True

    # README (raw media type per WARN 2)
    status, headers, body, terminal = api_with_retry(
        f"https://api.github.com/repos/{owner_q}/{name_q}/readme",
        token,
        accept="application/vnd.github.raw",
    )
    if not terminal:
        all_terminal = False
    if status == 200:
        out["readme_text"] = body
        out["readme_size"] = len(body)
        out["readme_ok"] = True
        # Also fetch path metadata (lightweight)
        s2, _, b2, _ = api_with_retry(
            f"https://api.github.com/repos/{owner_q}/{name_q}/readme",
            token,
            accept="application/vnd.github+json",
        )
        if s2 == 200:
            try:
                out["readme_path"] = json.loads(b2).get("path")
            except Exception:
                out["readme_path"] = None
    elif status == 404:
        out["readme_text"] = ""
        out["readme_ok"] = False
        out["readme_error"] = "no-readme"
    elif status in TERMINAL_STATUS:
        out["readme_text"] = ""
        out["readme_ok"] = False
        out["readme_error"] = f"http-{status}: {body[:200]}"
    else:
        # Non-terminal — don't cache
        out["readme_text"] = ""
        out["readme_ok"] = False
        out["readme_error"] = f"TRANSIENT http-{status}: {body[:200]}"

    # Root contents
    status, headers, body, terminal = api_with_retry(
        f"https://api.github.com/repos/{owner_q}/{name_q}/contents/",
        token,
    )
    if not terminal:
        all_terminal = False
    if status == 200:
        try:
            j = json.loads(body)
            if isinstance(j, list):
                out["root_files"] = [
                    {"name": it.get("name"), "type": it.get("type"), "size": it.get("size")}
                    for it in j[:100]
                ]
                out["contents_ok"] = True
            else:
                out["root_files"] = []
                out["contents_ok"] = False
                out["contents_error"] = "not-list"
        except Exception as e:
            out["root_files"] = []
            out["contents_ok"] = False
            out["contents_error"] = f"parse-fail: {e}"
    elif status == 404:
        out["root_files"] = []
        out["contents_ok"] = False
        out["contents_error"] = "no-contents"
    elif status in TERMINAL_STATUS:
        out["root_files"] = []
        out["contents_ok"] = False
        out["contents_error"] = f"http-{status}: {body[:200]}"
    else:
        out["root_files"] = []
        out["contents_ok"] = False
        out["contents_error"] = f"TRANSIENT http-{status}: {body[:200]}"

    return out, all_terminal


# WARN 16: validate repo identifier (GitHub owner/name charset)
VALID_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-._]{0,99}$")


def main():
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("ERROR: GITHUB_TOKEN not set", file=sys.stderr)
        sys.exit(1)

    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    repos = []
    with open(TIER_B_METRICS) as f:
        for line in f:
            r = json.loads(line)
            full = r["full_name"]
            if "/" in full:
                owner, name = full.split("/", 1)
                if VALID_IDENT_RE.match(owner) and VALID_IDENT_RE.match(name):
                    repos.append((owner, name))
                else:
                    print(f"WARN: skipping invalid identifier: {full}", file=sys.stderr)

    print(f"Tier B repos: {len(repos)}")

    done = 0
    skipped = 0
    errors = 0
    retried = 0
    t0 = time.time()

    def is_retryable_error(existing):
        """Detect entries that should be re-fetched: v2 TRANSIENT markers OR v1 legacy
        errors that look transient (5xx, network, 429). 404 and auth errors stay cached."""
        if existing.get("_retry_on_next_run"):
            return True
        for err_key in ("readme_error", "contents_error"):
            err = existing.get(err_key, "") or ""
            if err.startswith("TRANSIENT"):
                return True
            # v1 legacy heuristic
            if any(pat in err for pat in ("http-5", "http--1", "http-429")):
                return True
        return False

    for i, (owner, name) in enumerate(repos):
        cache_path = CACHE_DIR / f"{owner}__{name}.json"
        existing = load_cache_entry(cache_path)
        # Skip if cache exists AND is terminal (not a transient error stub)
        if existing is not None:
            if not is_retryable_error(existing):
                skipped += 1
                continue
            else:
                retried += 1  # will re-fetch

        try:
            result, terminal = fetch_one(owner, name, token)
        except Exception as e:
            print(f"[{i+1}/{len(repos)}] {owner}/{name}: EXCEPTION {e}", file=sys.stderr)
            errors += 1
            continue

        if not terminal:
            # Transient — persist with a marker so next run retries
            result["_retry_on_next_run"] = True

        atomic_write_json(cache_path, result)
        done += 1

        # Heartbeat
        if (i + 1) % 50 == 0:
            elapsed = time.time() - t0
            eta = elapsed / max(done, 1) * (len(repos) - i - 1 - skipped)
            r_ok = "ok" if result.get("readme_ok") else "miss"
            c_ok = "ok" if result.get("contents_ok") else "miss"
            t_tag = "TERMINAL" if terminal else "TRANSIENT"
            print(f"[{i+1}/{len(repos)}] {owner}/{name}  readme={r_ok} contents={c_ok}  {t_tag}  done={done} skipped={skipped} retried={retried} errors={errors}  ETA={int(eta)}s")

    print(f"\nDONE. fetched={done}, skipped={skipped}, retried={retried}, errors={errors}, total time={int(time.time() - t0)}s")


if __name__ == "__main__":
    main()
