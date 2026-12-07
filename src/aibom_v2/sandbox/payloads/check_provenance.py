"""Check every provenance object of a recipe against the frozen tree at /src (mounted read-only).

    check_provenance.py '<json list of {where, file, line_start, line_end, quote}>' [<tree root, default /src>]

For each object: the path must stay inside the tree and name a regular file, with no symbolic link anywhere on the
way; the line range must exist; the text of those lines must equal the quote after whitespace normalisation (runs
of white space collapse to one space, leading and trailing white space is dropped). Prints a JSON list with one
entry per object: ``{"where", "ok", "reason"}``. Exit status 0 only if all are ok.
"""

from __future__ import annotations

import json
import os
import stat
import sys

ROOT = "/src"
MAX_BYTES = 4 * 1024 * 1024


def normalise(text: str) -> str:
    return " ".join(text.split())


def check(item: dict, root: str = ROOT) -> str | None:
    parts = item["file"].split("/")
    if not item["file"] or item["file"].startswith("/") or any(p in ("", ".", "..") for p in parts) or parts[0] == ".git":
        return "path is not a plain relative path inside the tree"
    current = root
    for i, part in enumerate(parts):
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except OSError:
            return "no such file in the frozen tree"
        last = i == len(parts) - 1
        if stat.S_ISLNK(st.st_mode):
            return "path goes through a symbolic link"
        if last and not stat.S_ISREG(st.st_mode):
            return "not a regular file"
        if not last and not stat.S_ISDIR(st.st_mode):
            return "path component is not a directory"
    if st.st_size > MAX_BYTES:
        return "file too large to check"
    fd = os.open(current, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        text = fh.read(MAX_BYTES + 1).decode("utf-8", errors="replace")
    lines = text.splitlines()
    start, end = item["line_start"], item["line_end"]
    if not 1 <= start <= end <= len(lines):
        return f"line range {start}-{end} is outside the file ({len(lines)} lines)"
    if normalise("\n".join(lines[start - 1 : end])) != normalise(item["quote"]):
        return "quote does not match the text of those lines"
    return None


def main() -> int:
    items = json.loads(sys.argv[1])
    root = sys.argv[2] if len(sys.argv) > 2 else ROOT
    out = []
    for item in items:
        reason = check(item, root)
        out.append({"where": item["where"], "ok": reason is None, "reason": reason})
    print(json.dumps(out))
    return 0 if all(o["ok"] for o in out) else 1


if __name__ == "__main__":
    sys.exit(main())
