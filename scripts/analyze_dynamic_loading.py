#!/usr/bin/env python3
"""
V2 (reviewer 2, C2a): quantify dynamic/config-driven loading, the ceiling on any
static extractor. AST-parses the full source of the cached Sample-30 repos and
classifies every from_pretrained(...) / load_dataset(...) call site by its first
argument:
  - literal   : a string constant ("org/model") -> statically resolvable
  - dynamic   : a Name / Attribute / Subscript / f-string / call -> needs a config
                value, env var, or runtime value to resolve

The literal fraction upper-bounds what a string-matching extractor can recover;
the dynamic fraction is the residual that static analysis cannot pin to an ID.

Offline: reads data/tool_baseline_30/repos/<repo>/**/*.py. No network.
Output: data/h5_extractor_precision/dynamic_loading_audit.json
"""
import ast, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOS = ROOT / "data/tool_baseline_30/repos"
OUT = ROOT / "data/h5_extractor_precision/dynamic_loading_audit.json"
SINKS = {"from_pretrained", "load_dataset"}


def arg_kind(node):
    """Classify the first argument of a sink call."""
    if not node.args:
        return "noarg"
    a = node.args[0]
    if isinstance(a, ast.Constant) and isinstance(a.value, str):
        return "literal"
    if isinstance(a, ast.JoinedStr):           # f-string
        return "dynamic"
    return "dynamic"                            # Name / Attribute / Subscript / Call / etc.


def scan_file(path):
    if not path.is_file():
        return []
    try:
        tree = ast.parse(path.read_text(errors="ignore"))
    except (SyntaxError, ValueError, OSError):
        return []
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        fn = n.func
        name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else None)
        if name in SINKS:
            sink = "model" if name == "from_pretrained" else "dataset"
            out.append((sink, arg_kind(n)))
    return out


def main():
    repos = sorted(d for d in REPOS.iterdir() if d.is_dir())
    tally = {"model": {"literal": 0, "dynamic": 0, "noarg": 0},
             "dataset": {"literal": 0, "dynamic": 0, "noarg": 0}}
    repos_with_calls = 0
    for rd in repos:
        hits = []
        for py in rd.rglob("*.py"):
            hits.extend(scan_file(py))
        if hits:
            repos_with_calls += 1
        for sink, kind in hits:
            tally[sink][kind] += 1

    def frac(d):
        tot = d["literal"] + d["dynamic"] + d["noarg"]
        return round(100 * d["literal"] / tot, 1) if tot else None

    allcalls = {k: tally["model"][k] + tally["dataset"][k] for k in ("literal", "dynamic", "noarg")}
    tot = sum(allcalls.values())
    summary = {
        "n_repos": len(repos),
        "n_repos_with_sink_calls": repos_with_calls,
        "per_sink": tally,
        "literal_pct": {"model": frac(tally["model"]), "dataset": frac(tally["dataset"])},
        "overall": allcalls,
        "overall_literal_pct": round(100 * allcalls["literal"] / tot, 1) if tot else None,
        "overall_dynamic_pct": round(100 * allcalls["dynamic"] / tot, 1) if tot else None,
    }
    OUT.write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
