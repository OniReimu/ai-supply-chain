"""Hash an installed environment: every regular file under the given roots, grouped by the distribution that owns it.

    snapshot_env.py <root> [<root> ...]

Prints one JSON object:

``tree_sha256``    one hash over every regular file (path and content) and every symlink (path and target)
``distributions``  per installed distribution, keyed ``<directory>::<name>==<version>``: a hash over its installed
                   regular files (path and content), their number, and for a Python distribution the platform tags
                   of its WHEEL file. A Python distribution owns the files its RECORD lists; a Node package owns
                   the files of its directory under ``node_modules`` (nested packages own theirs).
``paths``          files that no distribution owns, grouped by directory (at most four levels below the root),
                   one hash per group

Two snapshots are compared on the host (``harness.env_changes``). Nothing is imported or executed from the tree;
links are never followed. Runs as the unprivileged user with the roots mounted read-only.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import stat
import sys

MAX_FILES = 600000
GROUP_DEPTH = 4


def sha256_path(path: str) -> str | None:
    digest = hashlib.sha256()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_small(path: str, limit: int = 8 * 1024 * 1024) -> bytes | None:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def metadata_field(text: str, field: str) -> str | None:
    for line in text.splitlines():
        if not line.strip():
            break
        if line.lower().startswith(field.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return None


def python_distribution(dist_info: str) -> tuple[str, dict, list[str]] | None:
    """Key, description and owned files (absolute paths) of one ``*.dist-info`` directory."""
    site = os.path.dirname(dist_info)
    meta = read_small(os.path.join(dist_info, "METADATA"))
    record = read_small(os.path.join(dist_info, "RECORD"))
    if meta is None or record is None:
        return None
    text = meta.decode("utf-8", errors="replace")
    name, version = metadata_field(text, "Name"), metadata_field(text, "Version")
    wheel = (read_small(os.path.join(dist_info, "WHEEL")) or b"").decode("utf-8", errors="replace")
    tags = sorted(line.split(":", 1)[1].strip() for line in wheel.splitlines() if line.lower().startswith("tag:"))
    owned = []
    for row in csv.reader(record.decode("utf-8", errors="replace").splitlines()):
        if row and row[0]:
            owned.append(os.path.normpath(os.path.join(site, row[0])))
    return f"{site}::{name}=={version}", {"kind": "python", "name": name, "version": version, "platform_tags": tags}, owned


def node_package_dir(path: str) -> str | None:
    """The directory of the innermost ``node_modules`` package that contains the file ``path``."""
    parts = path.split("/")
    for i in range(len(parts) - 2, -1, -1):
        if parts[i] != "node_modules":
            continue
        depth = 2 if parts[i + 1].startswith("@") else 1
        if i + depth < len(parts) - 1:  # the file lies inside node_modules/<name> or node_modules/@scope/<name>
            return "/".join(parts[: i + 1 + depth])
    return None


def snapshot(roots: list[str]) -> dict:
    files: dict[str, str] = {}
    links: dict[str, str] = {}
    dist_infos: list[str] = []
    total_bytes = 0
    truncated = False
    for root in roots:
        for parent, dirs, names in os.walk(root, followlinks=False):
            dirs.sort()
            for d in list(dirs):
                full = os.path.join(parent, d)
                if os.path.islink(full):
                    links[full] = os.readlink(full)
                elif d.endswith(".dist-info"):
                    dist_infos.append(full)
            for name in sorted(names):
                full = os.path.join(parent, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    links[full] = os.readlink(full)
                elif stat.S_ISREG(st.st_mode):
                    if len(files) >= MAX_FILES:
                        truncated = True
                        continue
                    digest = sha256_path(full)
                    if digest is not None:
                        files[full] = digest
                        total_bytes += st.st_size
    owner: dict[str, str] = {}
    distributions: dict[str, dict] = {}
    for dist_info in sorted(dist_infos):
        found = python_distribution(dist_info)
        if found is None:
            continue
        key, info, owned = found
        distributions[key] = info
        for path in owned:
            owner.setdefault(path, key)
    node_meta: dict[str, dict] = {}
    for path in files:
        if path in owner:
            continue
        package = node_package_dir(path)
        if package is None:
            continue
        if package not in node_meta:
            try:
                data = json.loads(read_small(os.path.join(package, "package.json")) or b"{}")
            except ValueError:
                data = {}
            data = data if isinstance(data, dict) else {}
            node_meta[package] = {"kind": "node", "name": data.get("name"), "version": data.get("version"),
                                  "platform_tags": sorted(f"{k}={v}" for k in ("os", "cpu", "libc") for v in (data.get(k) or []) if isinstance(v, str))
                                  if all(isinstance(data.get(k) or [], list) for k in ("os", "cpu", "libc")) else []}  # fmt: skip
        key = f"{package}::{node_meta[package]['name']}=={node_meta[package]['version']}"
        distributions.setdefault(key, node_meta[package])
        owner[path] = key
    per_dist: dict[str, list[str]] = {}
    per_group: dict[str, list[str]] = {}
    tree = hashlib.sha256()
    for path in sorted(files):
        line = f"{path}\0{files[path]}\n"
        tree.update(line.encode("utf-8", errors="surrogateescape"))
        if path in owner:
            per_dist.setdefault(owner[path], []).append(line)
        else:
            root = next(r for r in roots if path == r or path.startswith(r.rstrip("/") + "/"))
            below = os.path.dirname(path)[len(root.rstrip("/")):].strip("/").split("/")
            group = "/".join([root.rstrip("/")] + [p for p in below[:GROUP_DEPTH] if p])
            per_group.setdefault(group, []).append(line)
    for path in sorted(links):
        tree.update(f"{path}\0-> {links[path]}\n".encode("utf-8", errors="surrogateescape"))
    for key, info in distributions.items():
        lines = per_dist.get(key, [])
        info["files"] = len(lines)
        info["sha256"] = hashlib.sha256("".join(lines).encode("utf-8", errors="surrogateescape")).hexdigest()
    paths = {g: hashlib.sha256("".join(v).encode("utf-8", errors="surrogateescape")).hexdigest() for g, v in sorted(per_group.items())}
    return {"roots": roots, "tree_sha256": tree.hexdigest(), "files": len(files), "bytes": total_bytes, "symlinks": len(links),
            "truncated": truncated, "distributions": dict(sorted(distributions.items())), "paths": paths}  # fmt: skip


def main() -> int:
    print(json.dumps(snapshot(sys.argv[1:] or ["/work/env"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
