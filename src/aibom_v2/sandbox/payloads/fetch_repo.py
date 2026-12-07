"""Fetch one commit of a repository into /src, inside the sandbox. Nothing the repository ships is executed.

    fetch_repo.py [--dest <dir>] <url> <40-hex sha>

``git init``; ``git fetch --depth 1 --no-tags origin <sha>`` (the exact commit, no history, no tags, no
submodules); then a checkout with hooks disabled, the LFS filter neutralised and no credential helper. Before the
checkout the script lists the filter drivers that are configured and the filter names the commit's
``.gitattributes`` files ask for, and refuses if any driver other than the neutralised ``lfs`` has a command.
Git is called by absolute path with a fixed environment; the proxy and CA settings, when there are any, come from
the system git configuration and the variables the harness sets.

Prints one JSON object. Exit status 0 = checked out; 3 = the remote refused the commit; 4 = refused by this
script; 5 = any other git failure.

``--test-allow-file-protocol`` and ``--test-git-config key=value`` exist for the security tests of the sandbox
(a hand-made repository inside the test container, a deliberately configured filter driver). The harness never
passes them.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

DEST = "/src"
GIT = "/usr/bin/git"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REFUSED_BY_REMOTE = ("not our ref", "couldn't find remote ref", "unadvertised object", "no such remote ref")
PASS_THROUGH = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "SSL_CERT_FILE", "GIT_SSL_CAINFO",
                "SSLKEYLOGFILE")  # fmt: skip


def main(argv: list[str]) -> int:
    allow_file, extra_config = False, []
    args = []
    it = iter(argv)
    global DEST
    for a in it:
        if a == "--dest":  # where to put the tree (default /src); the tool-run mode fetches a tool's source elsewhere
            DEST = next(it)
        elif a == "--test-allow-file-protocol":
            allow_file = True
        elif a == "--test-git-config":
            extra_config.append(next(it))
        else:
            args.append(a)
    url, sha = args
    result: dict = {"url": url, "sha": sha, "ok": False}

    def finish(code: int, **fields) -> int:
        result.update(fields)
        print(json.dumps(result))
        return code

    if not SHA_RE.match(sha):
        return finish(4, refused="sha is not 40 hex digits")
    if not (url.startswith("https://") or (allow_file and url.startswith("file:///"))):
        return finish(4, refused="url scheme")
    if os.listdir(DEST):
        return finish(4, refused="/src is not empty")

    env = {k: os.environ[k] for k in PASS_THROUGH if k in os.environ}
    env.update({
        "PATH": "/usr/bin:/bin", "HOME": "/tmp/aibom-git-home", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "GIT_LFS_SKIP_SMUDGE": "1",
    })  # fmt: skip
    os.makedirs(env["HOME"], exist_ok=True)
    safe = [
        "-c", "core.hooksPath=/dev/null", "-c", f"protocol.file.allow={'always' if allow_file else 'never'}",
        "-c", "protocol.ext.allow=never", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.required=false", "-c", "credential.helper=", "-c", "core.fsmonitor=false",
        "-c", "submodule.recurse=false", "-c", "fetch.recurseSubmodules=false", "-c", "advice.detachedHead=false",
        "-c", f"safe.directory={DEST}", "-c", "core.symlinks=true", "-c", "gc.auto=0",
    ]  # fmt: skip
    for item in extra_config:
        safe += ["-c", item]

    def git(*a: str, binary: bool = False) -> subprocess.CompletedProcess:
        return subprocess.run([GIT, *safe, "-C", DEST, *a], env=env, capture_output=True, text=not binary, timeout=3000)

    for step in (("init", "-q"), ("remote", "add", "origin", url)):
        proc = git(*step)
        if proc.returncode != 0:
            return finish(5, error=f"git {step[0]}: {proc.stderr.strip()[-500:]}")
    proc = git("fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", sha)
    if proc.returncode != 0:
        refused = any(marker in proc.stderr.lower() for marker in REFUSED_BY_REMOTE)
        return finish(3 if refused else 5, error=f"git fetch: {proc.stderr.strip()[-800:]}", remote_refused_exact_sha=refused)
    fetched = git("rev-parse", "FETCH_HEAD").stdout.strip()
    if fetched != sha:
        return finish(5, error=f"fetched {fetched}, wanted {sha}")

    # Filter drivers with a command, whatever configured them.
    configured = {}
    listing = git("config", "--get-regexp", r"^filter\..*\.(smudge|clean|process)$")
    if listing.returncode not in (0, 1):
        return finish(5, error=f"git config: {listing.stderr.strip()}")
    for line in listing.stdout.splitlines():
        key, _, value = line.partition(" ")
        if value.strip():
            configured.setdefault(key.split(".")[1], []).append(key)
    # Filter names the commit's .gitattributes files request.
    named: set[str] = set()
    tree = git("ls-tree", "-r", "-z", "--name-only", "FETCH_HEAD", binary=True)
    if tree.returncode != 0:
        return finish(5, error="git ls-tree failed")
    paths = [p for p in tree.stdout.split(b"\0") if p]
    for path in paths:
        if path == b".gitattributes" or path.endswith(b"/.gitattributes"):
            blob = git("cat-file", "blob", "FETCH_HEAD:" + os.fsdecode(path), binary=True)
            if blob.returncode == 0:
                named.update(m.decode("ascii", "replace") for m in re.findall(rb"(?:^|\s)filter=([^\s]+)", blob.stdout[:1_000_000]))
    result.update({"attribute_filters": sorted(named), "configured_filters": sorted(configured), "tree_entries": len(paths)})
    if configured:
        return finish(4, refused=f"a git filter driver is configured and would run at checkout: {sorted(configured)}")

    proc = git("checkout", "--detach", "FETCH_HEAD")
    if proc.returncode != 0:
        return finish(5, error=f"git checkout: {proc.stderr.strip()[-800:]}")
    head = git("rev-parse", "HEAD").stdout.strip()
    if head != sha:
        return finish(5, error=f"checked out {head}, wanted {sha}")
    version = subprocess.run([GIT, "--version"], env=env, capture_output=True, text=True).stdout.strip()
    return finish(0, ok=True, head=head, git_version=version, git_options=safe, shallow=os.path.exists(os.path.join(DEST, ".git", "shallow")),
                  gitmodules_present=b".gitmodules" in paths, submodules_fetched=os.path.isdir(os.path.join(DEST, ".git", "modules")))  # fmt: skip


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
