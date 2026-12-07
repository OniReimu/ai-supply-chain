"""Package inventory of every Python environment of a run, read from metadata files.

No interpreter of an environment is executed: an environment built by the repository is untrusted, and so is its
``python``. This script runs under the image's interpreter (``-I``), with no network, and reads
``*.dist-info/METADATA``, ``*.egg-info/PKG-INFO`` and ``node_modules/*/package.json`` under the image's own
site-packages and the directories given as arguments (default /work/env and /work/repo)
(regular files only, no link followed, bounded sizes). Prints JSON: one entry per directory holding distributions.
The metadata is what the installer wrote; code in the environment could have rewritten it, so this is a record of
the environment as it presents itself after the run.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import sysconfig

ROOTS = [sysconfig.get_paths()["purelib"], *(sys.argv[1:] or ["/work/env", "/work/repo"])]
MAX_DISTRIBUTIONS = 20000
HEAD = 65536


def read_meta(path: str) -> tuple[str | None, str | None]:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return None, None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, None
    with os.fdopen(fd, "rb") as fh:
        head = fh.read(HEAD).decode("utf-8", errors="replace")
    name = version = None
    for line in head.splitlines():
        if not line.strip():
            break
        if line.startswith("Name:") and name is None:
            name = line[5:].strip()
        elif line.startswith("Version:") and version is None:
            version = line[8:].strip()
    return name, version


def read_package_json(path: str) -> tuple[str | None, str | None]:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            return None, None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None, None
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("version"), str):
        return None, None
    return data["name"], data["version"]


def main() -> int:
    by_dir: dict[str, list[str]] = {}
    total = 0
    for root in ROOTS:
        for parent, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(parent, d)) and d not in (".git", "__pycache__")]
            if os.path.basename(parent) == "node_modules" or os.path.basename(os.path.dirname(parent)) == "node_modules":
                for name in list(dirs):  # node_modules/<pkg> and node_modules/@scope/<pkg>
                    dist, version = read_package_json(os.path.join(parent, name, "package.json"))
                    if dist is not None and total < MAX_DISTRIBUTIONS:
                        by_dir.setdefault(os.path.join(parent, name).split("/node_modules/")[0] + "/node_modules", []).append(f"{dist}@{version}")
                        total += 1
            for name in list(dirs) + files:
                if name.endswith(".dist-info"):
                    meta = os.path.join(parent, name, "METADATA")
                elif name.endswith(".egg-info"):
                    meta = os.path.join(parent, name, "PKG-INFO") if name in dirs else os.path.join(parent, name)
                else:
                    continue
                if name in dirs:
                    dirs.remove(name)
                dist, version = read_meta(meta)
                if dist is not None and total < MAX_DISTRIBUTIONS:
                    by_dir.setdefault(parent, []).append(f"{dist}=={version}")
                    total += 1
    out = [{"site_packages": d, "source": "package.json" if d.endswith("/node_modules") else "dist-info/egg-info metadata",
            "packages": sorted(set(p), key=str.lower)} for d, p in sorted(by_dir.items())]
    json.dump({"environments": out, "distributions": total, "truncated": total >= MAX_DISTRIBUTIONS}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
