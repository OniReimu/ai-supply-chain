#!/usr/bin/env python3
"""
R9 (reviewer Q8): does a detected "service" reflect mere SDK presence or actual
provider usage (client construction / invoked inference)?

The extractor flags a service from an SDK import alone (github_hf_crawler.py:544).
This audit re-scans the cached Sample-30 source trees and, for each repo that
imports a provider SDK, checks whether the code also CONSTRUCTS a client or
INVOKES an inference call. It reports how many import-only vs constructed/invoked,
i.e. the precision of the stricter "invoked-service" reading.

Offline: reads data/tool_baseline_30/repos/<repo>/**/*.py. No network.
Output: data/h5_extractor_precision/service_usage_audit.json
"""
import json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOS = ROOT / "data/tool_baseline_30/repos"
OUT = ROOT / "data/h5_extractor_precision/service_usage_audit.json"

# provider -> (import regex, [construction/invocation regexes])
PROV = {
    "openai": (r"\b(import\s+openai|from\s+openai\b|langchain_openai)",
               [r"\bOpenAI\s*\(", r"\bAsyncOpenAI\s*\(", r"\bAzureOpenAI\s*\(",
                r"\bChatOpenAI\s*\(", r"\bAzureChatOpenAI\s*\(",
                r"\.chat\.completions\.create", r"\.completions\.create",
                r"\.embeddings\.create", r"ChatCompletion\.create", r"\.responses\.create"]),
    "anthropic": (r"\b(import\s+anthropic|from\s+anthropic\b|langchain_anthropic)",
                  [r"\bAnthropic\s*\(", r"\bAsyncAnthropic\s*\(", r"\bChatAnthropic\s*\(",
                   r"\.messages\.create", r"\.completions\.create"]),
    "google_genai": (r"\b(google\.generativeai|google\.genai|import\s+genai)",
                     [r"GenerativeModel\s*\(", r"\.generate_content\s*\(",
                      r"genai\.configure\s*\(", r"\.models\.generate_content"]),
    "cohere": (r"\b(import\s+cohere|from\s+cohere\b)",
               [r"cohere\.Client\w*\s*\(", r"\bClientV2\s*\(", r"\.chat\s*\(", r"\.embed\s*\("]),
    "mistral": (r"\b(import\s+mistralai|from\s+mistralai\b)",
                [r"\bMistral\w*\s*\(", r"\.chat\.complete", r"\.complete\s*\("]),
}


def scan_repo(repo_dir):
    imports, invoked = set(), set()
    for py in repo_dir.rglob("*.py"):
        try:
            txt = py.read_text(errors="ignore")
        except OSError:
            continue
        for prov, (imp_re, call_res) in PROV.items():
            if re.search(imp_re, txt):
                imports.add(prov)
                if any(re.search(c, txt) for c in call_res):
                    invoked.add(prov)
    return imports, invoked


def main():
    repos = sorted(d for d in REPOS.iterdir() if d.is_dir())
    n_import, n_invoked, rows = 0, 0, []
    for rd in repos:
        imports, invoked = scan_repo(rd)
        if not imports:
            continue
        n_import += 1
        if invoked:
            n_invoked += 1
        rows.append({"repo": rd.name.replace("__", "/", 1),
                     "imports": sorted(imports), "invoked": sorted(invoked),
                     "import_only": sorted(imports - invoked)})
    summary = {
        "n_repos_scanned": len(repos),
        "n_service_import_repos": n_import,
        "n_service_invoked_repos": n_invoked,
        "n_import_only_repos": n_import - n_invoked,
        "invoked_share_of_detected": round(n_invoked / n_import, 3) if n_import else None,
        "per_repo": rows,
    }
    OUT.write_text(json.dumps(summary, indent=2))
    print(json.dumps({k: v for k, v in summary.items() if k != "per_repo"}, indent=2))
    print("\nper-repo:")
    for r in rows:
        print(f"  {r['repo']:42s} import={r['imports']} invoked={r['invoked']}")


if __name__ == "__main__":
    main()
