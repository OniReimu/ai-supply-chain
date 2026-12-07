"""Attach the third-party source trees that ast_local_baseline.py and make_case_analysis.py read.

Run from the package root with the Python standard library only:
    python3 prepare_sources.py --list           # print repo_id, clone URL and frozen commit, tab-separated
    python3 prepare_sources.py TREES_DIR        # TREES_DIR/<repo_id>/ = that repository at that commit

For each of the 89 analysed repositories the second form checks every file of TREES_DIR/<repo_id> against the
SHA-256 recorded in the frozen checkout.json (paths under .git/ are skipped), links the tree as source/ inside
the repository's annotation run directory, and writes data/v2/exp005_study_analysis_local/: the analysis
directory with the absolute run paths in audit_presplit.json rewritten to this package. Nothing shipped is
modified.
"""
import hashlib
import json
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parent
RUNS = PKG / "experiments/EXP-2026-005/annotation/.deployment/study-e5b58dbfb3ba43fd9b36c257bd52f33c/runs"
A = PKG / "data/v2/exp005_study_analysis"
LOCAL = PKG / "data/v2/exp005_study_analysis_local"
SELECTED = PKG / "data/v2/exp005_study/selected/study.repositories.json"


def run_dirs():
    """repo_id -> annotation run directory holding checkout.json (same rule as the two scripts)."""
    scope = json.loads((A / "audit_presplit.json").read_text())["scope"]
    out = {}
    for repo in sorted((A / "repos89.txt").read_text().strip().split(",")):
        if repo in scope:
            out[repo] = RUNS / scope[repo]["run"].split("/runs/", 1)[1]
        else:
            cands = [p for p in sorted((RUNS / repo / "discovery/A").iterdir()) if (p / "checkout.json").is_file()]
            if len(cands) != 1:
                raise SystemExit(f"{repo}: expected one discovery/A run with checkout.json, found {len(cands)}")
            out[repo] = cands[0]
    return out


def main():
    dirs = run_dirs()
    if sys.argv[1:] == ["--list"]:
        urls = {r["id"]: r["url"] for r in json.loads(SELECTED.read_text())["repositories"]}
        for repo, d in dirs.items():
            print(f"{repo}\t{urls[repo]}.git\t{json.loads((d / 'checkout.json').read_text())['sha']}")
        return
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    trees = Path(sys.argv[1]).resolve()
    if LOCAL.exists():
        raise SystemExit(f"{LOCAL} exists; unpack a fresh copy of the package")
    bad = 0
    for repo, d in dirs.items():
        tree = trees / repo
        files = json.loads((d / "checkout.json").read_text())["files"]
        for rel, digest in files.items():
            if rel.startswith(".git/"):
                continue
            p = tree / rel
            if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
                bad += 1
                print(f"MISMATCH {repo}: {rel}", file=sys.stderr)
        (d / "source").symlink_to(tree, target_is_directory=True)
    LOCAL.mkdir()
    for p in A.iterdir():
        if p.name != "audit_presplit.json":
            (LOCAL / p.name).symlink_to(Path("../exp005_study_analysis") / p.name)
    presplit = json.loads((A / "audit_presplit.json").read_text())
    for v in presplit["scope"].values():
        v["run"] = str(RUNS / v["run"].split("/runs/", 1)[1])
    (LOCAL / "audit_presplit.json").write_text(json.dumps(presplit, indent=1))
    print(f"linked {len(dirs)} source trees; {bad} files differ from checkout.json; wrote {LOCAL.relative_to(PKG)}")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
