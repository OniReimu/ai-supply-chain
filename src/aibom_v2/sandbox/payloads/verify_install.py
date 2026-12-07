"""Check that what was installed is the artefact that was fetched and hashed (tool-run mode, before the run phase).

    verify_install.py '<json spec>'

The spec names the kind of source, the distribution's expected name and version, the artefact (or the fetched tree)
and the entry point the run command will invoke. Printed: one JSON object with ``ok``, the artefact's sha256, the
distribution found, the number of files compared, every mismatch, and the resolved entry point. Exit 0 when ``ok``.

``pypi``  wheel: name and version from its METADATA; every file of the wheel present where pip puts it, with the same
          content (the installed RECORD is pip's own and is not compared; a script is compared after its ``#!python``
          line); pip's ``direct_url.json`` names the fetched file and its hash. sdist: name, version and
          ``direct_url.json`` only (there is no file list to compare; said so in the output).
``npm``   name and version from the tarball's ``package/package.json``; every file of the tarball present in
          ``node_modules/<name>`` with the same content.
``git``   every file of the fetched tree (``.git`` aside) present in the working copy with the same content, and a
          hash over that tree; name and version from the installed distribution if there is one, else from the
          tree's ``pyproject.toml``.
``url``   the fetched file still has the pinned sha256.

Entry point: ``console_script`` (a script of that distribution in the environment's ``bin``), ``bin`` (a link in
``node_modules/.bin`` into the package), ``python_module`` (a module file of the verified tree; refused if the
target's top level has a module of the same name, because ``python -m`` looks in the working directory first),
``file`` (a file whose content is the artefact or one of its archive members).

Nothing from the tool is imported or executed. Runs as the unprivileged user, no network, everything read-only.
"""

from __future__ import annotations

import configparser
import glob
import hashlib
import json
import os
import re
import stat
import sys
import tarfile
import zipfile

MAX_LISTED = 50


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str | None:
    """Hash of a regular file, without following a link; None if it is not one."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_file(path: str) -> bytes | None:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name or "").lower()


def metadata_field(text: str, field: str) -> str | None:
    for line in text.splitlines():
        if not line.strip():
            break
        if line.lower().startswith(field.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return None


class Check:
    def __init__(self, kind: str) -> None:
        self.out: dict = {"ok": False, "kind": kind, "files_compared": 0, "mismatches": [], "mismatch_count": 0}

    def bad(self, what: str) -> None:
        self.out["mismatch_count"] += 1
        if len(self.out["mismatches"]) < MAX_LISTED:
            self.out["mismatches"].append(what)

    def same(self, installed: str, expected: bytes, label: str, script: bool = False) -> None:
        self.out["files_compared"] += 1
        got = read_file(installed)
        if got is None:
            self.bad(f"missing: {label}")
        elif got != expected:
            if script and expected.startswith(b"#!python") and got.split(b"\n", 1)[1:] == expected.split(b"\n", 1)[1:]:
                return  # pip rewrites the interpreter line of a script, nothing else
            self.bad(f"differs: {label}")

    def identity(self, name: str | None, version: str | None, spec: dict) -> None:
        self.out["distribution"] = {"name": name, "version": version}
        if normalize(name or "") != normalize(spec["name"]):
            self.bad(f"distribution name {name!r} is not {spec['name']!r}")
        if version != spec["version"]:
            self.bad(f"distribution version {version!r} is not {spec['version']!r}")


def site_packages(venv: str) -> str | None:
    found = sorted(glob.glob(os.path.join(venv, "lib", "python*", "site-packages")))
    return found[0] if len(found) == 1 else None


def check_direct_url(check: Check, dist_info: str, url: str, digest: str | None) -> None:
    data = read_file(os.path.join(dist_info, "direct_url.json"))
    try:
        direct = json.loads(data) if data else None
    except ValueError:
        direct = None
    check.out["direct_url"] = direct
    if not isinstance(direct, dict) or direct.get("url") != url:
        check.bad(f"the installer does not record {url} as the origin of the distribution")
        return
    if digest is not None:
        info = direct.get("archive_info") or {}
        hashes = info.get("hashes") or {}
        if hashes.get("sha256") != digest and info.get("hash") != f"sha256={digest}":
            check.bad("the installer's recorded hash of the origin is not the artefact's")


def console_script(check: Check, entry_points: bytes | None, script_dir: str, name: str) -> None:
    parser = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    parser.optionxform = str  # type: ignore[assignment]
    try:
        parser.read_string((entry_points or b"").decode("utf-8", errors="replace"))
    except configparser.Error:
        pass
    target = parser.get("console_scripts", name, fallback=None) if parser.has_section("console_scripts") else None
    path = os.path.join(script_dir, name)
    entry = {"type": "console_script", "name": name, "path": path, "target": target, "sha256": sha256_file(path)}
    check.out["entry_point"] = entry
    if entry["sha256"] is None:
        check.bad(f"entry point {path} is not a regular file")
        return
    if target is None:
        if not check.out.get("script_members", {}).get(name):
            check.bad(f"{name} is not a console script of the distribution")
        return
    module, _, attr = target.partition(":")
    text = (read_file(path) or b"").decode("utf-8", errors="replace")
    if f"from {module.strip()} import {attr.strip().split('.')[0]}" not in text:
        check.bad(f"entry point {path} does not call {target} of the distribution")


def verify_wheel(check: Check, spec: dict) -> None:
    artifact, venv = spec["artifact"], spec["venv"]
    site = site_packages(venv)
    if site is None:
        check.bad(f"no single site-packages directory under {venv}")
        return
    with zipfile.ZipFile(artifact) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        dist_infos = sorted({n.split("/", 1)[0] for n in names if n.split("/", 1)[0].endswith(".dist-info")})
        if len(dist_infos) != 1:
            check.bad("the wheel does not have exactly one .dist-info directory")
            return
        dist_info = dist_infos[0]
        meta = wheel.read(f"{dist_info}/METADATA").decode("utf-8", errors="replace")
        check.identity(metadata_field(meta, "Name"), metadata_field(meta, "Version"), spec)
        entry_points = wheel.read(f"{dist_info}/entry_points.txt") if f"{dist_info}/entry_points.txt" in names else None
        check.out["script_members"] = {}
        check.out["not_compared"] = []
        for name in names:
            top, _, rest = name.partition("/")
            if name == f"{dist_info}/RECORD":
                continue
            if top.endswith(".data"):
                section, _, below = rest.partition("/")
                if section in ("purelib", "platlib"):
                    check.same(os.path.join(site, below), wheel.read(name), name)
                elif section == "scripts":
                    check.out["script_members"][below] = True
                    check.same(os.path.join(venv, "bin", below), wheel.read(name), name, script=True)
                elif section == "data":
                    check.same(os.path.join(venv, below), wheel.read(name), name)
                else:
                    check.out["not_compared"].append(name)
                continue
            check.same(os.path.join(site, name), wheel.read(name), name)
    check_direct_url(check, os.path.join(site, dist_info), "file://" + artifact, spec["artifact_sha256"])
    console_script(check, entry_points, os.path.join(venv, "bin"), spec["entry"]["console_script"])


def find_dist_info(site: str, name: str) -> str | None:
    for path in sorted(glob.glob(os.path.join(site, "*.dist-info"))):
        meta = read_file(os.path.join(path, "METADATA"))
        if meta and normalize(metadata_field(meta.decode("utf-8", errors="replace"), "Name") or "") == normalize(name):
            return path
    return None


def verify_sdist(check: Check, spec: dict) -> None:
    site = site_packages(spec["venv"])
    dist_info = find_dist_info(site, spec["name"]) if site else None
    if dist_info is None:
        check.bad(f"no installed distribution named {spec['name']}")
        return
    meta = (read_file(os.path.join(dist_info, "METADATA")) or b"").decode("utf-8", errors="replace")
    check.identity(metadata_field(meta, "Name"), metadata_field(meta, "Version"), spec)
    check.out["files_match"] = "not_applicable: built from a source distribution, there is no file list to compare"
    check_direct_url(check, dist_info, "file://" + spec["artifact"], spec["artifact_sha256"])
    console_script(check, read_file(os.path.join(dist_info, "entry_points.txt")), os.path.join(spec["venv"], "bin"), spec["entry"]["console_script"])


def verify_npm(check: Check, spec: dict) -> None:
    package_dir = os.path.join(spec["prefix"], "node_modules", *spec["name"].split("/"))
    package: dict = {}
    members: set[str] = set()
    with tarfile.open(spec["artifact"], "r:*") as tar:
        for member in tar:
            if not member.isreg():
                continue
            rel = member.name.split("/", 1)[1] if "/" in member.name else member.name
            if rel.startswith("/") or ".." in rel.split("/"):
                check.bad(f"unsafe member name in the tarball: {member.name}")
                continue
            data = tar.extractfile(member).read()  # type: ignore[union-attr]
            members.add(rel)
            if rel == "package.json":
                try:
                    package = json.loads(data)
                except ValueError:
                    package = {}
            check.same(os.path.join(package_dir, rel), data, rel)
    check.identity(package.get("name"), package.get("version"), spec)
    wanted = spec["entry"]["bin"]
    bins = package.get("bin")
    bins = {str(package.get("name", "")).split("/")[-1]: bins} if isinstance(bins, str) else (bins or {})
    link = os.path.join(spec["prefix"], "node_modules", ".bin", wanted)
    entry = {"type": "bin", "name": wanted, "path": link, "target": bins.get(wanted), "resolved": os.path.realpath(link)}
    check.out["entry_point"] = entry
    if wanted not in bins:
        check.bad(f"{wanted} is not a bin of the package")
        return
    rel = os.path.normpath(bins[wanted])
    if rel not in members:
        check.bad(f"the bin file {rel} is not in the tarball")
    if os.path.realpath(link) != os.path.realpath(os.path.join(package_dir, rel)):
        check.bad(f"{link} does not resolve to {rel} of the package")
    entry["sha256"] = sha256_file(os.path.realpath(link))


def tree_files(root: str) -> tuple[dict[str, str], dict[str, str]]:
    files: dict[str, str] = {}
    links: dict[str, str] = {}
    for parent, dirs, names in os.walk(root, followlinks=False):
        if parent == root and ".git" in dirs:
            dirs.remove(".git")
        dirs.sort()
        for name in sorted(names) + [d for d in dirs if os.path.islink(os.path.join(parent, d))]:
            full = os.path.join(parent, name)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                links[rel] = os.readlink(full)
            else:
                digest = sha256_file(full)
                if digest is not None:
                    files[rel] = digest
    return files, links


def pyproject_identity(root: str) -> tuple[str | None, str | None]:
    data = read_file(os.path.join(root, "pyproject.toml"))
    if data is None:
        return None, None
    try:
        import tomllib  # Python 3.11+

        project = tomllib.loads(data.decode("utf-8")).get("project") or {}
        return project.get("name"), project.get("version")
    except ImportError:
        section = re.search(r"(?ms)^\[project\]\s*$(.*?)(?=^\[|\Z)", data.decode("utf-8", errors="replace"))
        found = {k: re.search(rf'(?m)^{k}\s*=\s*["\']([^"\']+)["\']', section.group(1)) for k in ("name", "version")} if section else {}
        return tuple(found[k].group(1) if found.get(k) else None for k in ("name", "version"))  # type: ignore[return-value]
    except ValueError:
        return None, None


def verify_git(check: Check, spec: dict) -> None:
    fetched, links = tree_files(spec["fetched_tree"])
    working, working_links = tree_files(spec["source"])
    tree = hashlib.sha256()
    for rel in sorted(fetched):
        tree.update(f"{rel}\0{fetched[rel]}\n".encode("utf-8", errors="surrogateescape"))
        check.out["files_compared"] += 1
        if rel not in working:
            check.bad(f"missing: {rel}")
        elif working[rel] != fetched[rel]:
            check.bad(f"differs: {rel}")
    for rel in sorted(links):
        tree.update(f"{rel}\0-> {links[rel]}\n".encode("utf-8", errors="surrogateescape"))
        if working_links.get(rel) != links[rel]:
            check.bad(f"link differs: {rel}")
    check.out["tree_sha256"] = tree.hexdigest()
    extra = sorted(set(working) - set(fetched))
    check.out["files_added_by_install"] = {"count": len(extra), "first": extra[:MAX_LISTED]}
    entry = spec["entry"]
    if "console_script" in entry:
        site = site_packages(spec["venv"])
        dist_info = find_dist_info(site, spec["name"]) if site else None
        if dist_info is None:
            check.bad(f"no installed distribution named {spec['name']}")
            return
        meta = (read_file(os.path.join(dist_info, "METADATA")) or b"").decode("utf-8", errors="replace")
        check.identity(metadata_field(meta, "Name"), metadata_field(meta, "Version"), spec)
        check_direct_url(check, dist_info, "file://" + spec["source"], None)
        console_script(check, read_file(os.path.join(dist_info, "entry_points.txt")), os.path.join(spec["venv"], "bin"), entry["console_script"])
        return
    name, version = pyproject_identity(spec["fetched_tree"])
    check.out["distribution"] = {"installed": False, "name": name, "version": version, "from": "pyproject.toml of the fetched tree"}
    if name is not None and normalize(name) != normalize(spec["name"]):
        check.bad(f"the tree declares the name {name!r}, not {spec['name']!r}")
    if version is not None and version != spec["version"]:
        check.bad(f"the tree declares the version {version!r}, not {spec['version']!r}")
    module = entry["python_module"]
    base = os.path.join(entry.get("path", ""), *module.split("."))
    candidates = [base + "/__main__.py", base + ".py"]
    found = next((c for c in candidates if os.path.normpath(c) in fetched), None)
    check.out["entry_point"] = {"type": "python_module", "module": module, "path": os.path.join(spec["source"], found) if found else None,
                                "sha256": fetched.get(os.path.normpath(found)) if found else None,
                                "interpreter": entry["interpreter"]}  # fmt: skip
    if found is None:
        check.bad(f"module {module} is not a file of the fetched tree under {entry.get('path') or '.'}")
    top = module.split(".")[0]
    for shadow in (os.path.join(spec["target"], top), os.path.join(spec["target"], top + ".py")):
        if os.path.lexists(shadow):
            check.bad(f"{shadow} in the target would be imported instead of the tool's module {top}")
    if not os.access(entry["interpreter"], os.X_OK):
        check.bad(f"interpreter {entry['interpreter']} is not there")


def verify_url(check: Check, spec: dict) -> None:
    check.out["distribution"] = {"installed": False, "name": spec["name"], "version": spec["version"], "from": "the recipe; a release file declares none"}
    path = os.path.join(spec["env"], spec["entry"]["file"])
    digest = sha256_file(path)
    check.out["entry_point"] = {"type": "file", "path": path, "sha256": digest}
    check.out["files_compared"] = 1
    if digest is None:
        check.bad(f"entry point {path} is not a regular file")
        return
    if digest == spec["artifact_sha256"]:
        return
    members: set[str] = set()
    try:
        if tarfile.is_tarfile(spec["artifact"]):
            with tarfile.open(spec["artifact"], "r:*") as tar:
                members = {sha256_bytes(tar.extractfile(m).read()) for m in tar if m.isreg()}  # type: ignore[union-attr]
        elif zipfile.is_zipfile(spec["artifact"]):
            with zipfile.ZipFile(spec["artifact"]) as archive:
                members = {sha256_bytes(archive.read(n)) for n in archive.namelist() if not n.endswith("/")}
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        check.bad(f"the artefact cannot be read as an archive: {exc}")
    if digest not in members:
        check.bad(f"entry point {path} is neither the fetched file nor a member of it")


def verify(spec: dict) -> dict:
    check = Check(spec["kind"])
    if "artifact" in spec:
        digest = sha256_file(spec["artifact"])
        check.out["artifact"] = {"file": spec["artifact"], "sha256": digest}
        if digest is None or digest != spec["artifact_sha256"]:
            check.bad("the artefact no longer has the hash recorded when it was fetched")
            return check.out
    if spec["kind"] == "pypi":
        (verify_wheel if spec["artifact"].endswith(".whl") else verify_sdist)(check, spec)
    elif spec["kind"] == "npm":
        verify_npm(check, spec)
    elif spec["kind"] == "git":
        verify_git(check, spec)
    elif spec["kind"] == "url":
        verify_url(check, spec)
    else:
        check.bad(f"unknown kind {spec['kind']}")
    check.out["ok"] = check.out["mismatch_count"] == 0 and check.out["files_compared"] > 0
    return check.out


def main() -> int:
    result = verify(json.loads(sys.argv[1]))
    print(json.dumps(result))
    return 0 if result["ok"] else 4


if __name__ == "__main__":
    sys.exit(main())
