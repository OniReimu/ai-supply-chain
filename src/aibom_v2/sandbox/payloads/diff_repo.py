"""What the build and the scenario did to the working copy: /work/repo against the frozen tree /src.

Both are mounted read-only. Every path is examined with lstat, no link is followed. Reports created, modified and
deleted paths; for regular files the size and, up to a per-file and a total limit, the sha256. Output is bounded:
at most MAX_ENTRIES paths per list, with the full counts beside them. Prints JSON.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys

SRC, DST = "/src", "/work/repo"
MAX_ENTRIES = 5000
HASH_FILE_MAX = 64 * 1024 * 1024
HASH_TOTAL_MAX = 2 * 1024**3
_hashed = 0


def scan(root: str) -> dict[str, os.stat_result]:
    found: dict[str, os.stat_result] = {}
    stack = [""]
    while stack:
        rel = stack.pop()
        try:
            entries = list(os.scandir(os.path.join(root, rel)))
        except OSError:
            continue  # unreadable directory: its lstat entry is already recorded
        for entry in entries:
            path = os.path.join(rel, entry.name)
            st = entry.stat(follow_symlinks=False)
            found[path] = st
            if stat.S_ISDIR(st.st_mode):
                stack.append(path)
    return found


def kind(st: os.stat_result) -> str:
    for test, name in ((stat.S_ISREG, "file"), (stat.S_ISDIR, "dir"), (stat.S_ISLNK, "symlink"), (stat.S_ISFIFO, "fifo"),
                       (stat.S_ISSOCK, "socket"), (stat.S_ISCHR, "chardev"), (stat.S_ISBLK, "blockdev")):  # fmt: skip
        if test(st.st_mode):
            return name
    return "other"


def digest(path: str, st: os.stat_result) -> str | None:
    global _hashed
    if not stat.S_ISREG(st.st_mode) or st.st_size > HASH_FILE_MAX or _hashed + st.st_size > HASH_TOTAL_MAX:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as fh:
        while block := fh.read(1024 * 1024):
            h.update(block)
            _hashed += len(block)
    return h.hexdigest()


def describe(root: str, rel: str, st: os.stat_result) -> dict:
    entry = {"path": rel, "type": kind(st), "mode": oct(stat.S_IMODE(st.st_mode))}
    if stat.S_ISREG(st.st_mode):
        entry["size"] = st.st_size
        entry["sha256"] = digest(os.path.join(root, rel), st)
    elif stat.S_ISLNK(st.st_mode):
        try:
            entry["target"] = os.readlink(os.path.join(root, rel))
        except OSError:
            entry["target"] = None
    return entry


def main() -> int:
    global SRC, DST
    if len(sys.argv) == 3:
        SRC, DST = sys.argv[1], sys.argv[2]
    before, after = scan(SRC), scan(DST)
    created = sorted(set(after) - set(before))
    deleted = sorted(set(before) - set(after))
    modified = []
    for rel in sorted(set(before) & set(after)):
        a, b = before[rel], after[rel]
        if kind(a) != kind(b):
            modified.append(rel)
        elif stat.S_ISLNK(a.st_mode):
            if os.readlink(os.path.join(SRC, rel)) != os.readlink(os.path.join(DST, rel)):
                modified.append(rel)
        elif stat.S_ISREG(a.st_mode):
            if a.st_size != b.st_size or stat.S_IMODE(a.st_mode) & 0o777 != stat.S_IMODE(b.st_mode) & 0o777:
                modified.append(rel)
            else:
                da, db = digest(os.path.join(SRC, rel), a), digest(os.path.join(DST, rel), b)
                if da is None or db is None or da != db:
                    modified.append(rel)  # unverifiable counts as modified; the entry then carries sha256: null
    out = {
        "counts": {"created": len(created), "modified": len(modified), "deleted": len(deleted)},
        "truncated": any(len(lst) > MAX_ENTRIES for lst in (created, modified, deleted)),
        "created": [describe(DST, rel, after[rel]) for rel in created[:MAX_ENTRIES]],
        "modified": [{"before": describe(SRC, rel, before[rel]), "after": describe(DST, rel, after[rel])} for rel in modified[:MAX_ENTRIES]],
        "deleted": [describe(SRC, rel, before[rel]) for rel in deleted[:MAX_ENTRIES]],
        "hashed_bytes": _hashed,
    }
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
