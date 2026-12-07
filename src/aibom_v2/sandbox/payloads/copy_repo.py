"""Copy the frozen tree (/src, read-only) into the writable working copy (/work/repo).

Never follows a symbolic link: links are recreated as links with the same target text. Regular files are copied
byte for byte with their permission bits. Anything else (FIFO, socket, device) is refused and the copy fails; git
cannot store such files, so one would mean the tree is not what was fetched. Prints a JSON summary.
"""

from __future__ import annotations

import json
import os
import stat
import sys

SRC, DST = "/src", "/work/repo"


def copy_tree(src: str, dst: str) -> dict:
    counts = {"files": 0, "dirs": 0, "symlinks": 0, "bytes": 0, "special": []}
    stack = [""]
    while stack:
        rel = stack.pop()
        with os.scandir(os.path.join(src, rel)) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                rel_path = os.path.join(rel, entry.name)
                source, target = os.path.join(src, rel_path), os.path.join(dst, rel_path)
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    os.symlink(os.readlink(source), target)
                    counts["symlinks"] += 1
                elif stat.S_ISDIR(st.st_mode):
                    os.mkdir(target, 0o700)
                    stack.append(rel_path)
                    counts["dirs"] += 1
                elif stat.S_ISREG(st.st_mode):
                    in_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
                    out_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(in_fd, "rb") as fin, os.fdopen(out_fd, "wb") as fout:
                        while block := fin.read(1024 * 1024):
                            fout.write(block)
                            counts["bytes"] += len(block)
                    os.chmod(target, stat.S_IMODE(st.st_mode) & 0o777)
                    counts["files"] += 1
                else:
                    counts["special"].append(rel_path)
    # directory modes last, so that a read-only directory in the tree does not block its own population
    for root, dirs, _ in os.walk(src, followlinks=False):
        for name in dirs:
            path = os.path.join(root, name)
            if not os.path.islink(path):
                os.chmod(os.path.join(dst, os.path.relpath(path, src)), stat.S_IMODE(os.lstat(path).st_mode) & 0o777 | 0o700)
    return counts


def main() -> int:
    src, dst = (sys.argv[1], sys.argv[2]) if len(sys.argv) == 3 else (SRC, DST)
    if os.listdir(dst):
        print(json.dumps({"error": f"{dst} is not empty"}))
        return 4
    counts = copy_tree(src, dst)
    print(json.dumps(counts))
    return 4 if counts["special"] else 0


if __name__ == "__main__":
    sys.exit(main())
