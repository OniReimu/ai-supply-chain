"""Download a tool's distribution artifact into /work/env/dist and print its sha256 (tool-run mode).

    tool_fetch.py '<json source>'

``{"pypi": name, "version": v}``: ``pip download --no-deps`` (the file pip would install on this platform).
``{"npm": name, "version": v}``: ``npm pack`` (the registry tarball; no script runs).
``{"url": https://..., "sha256": h}``: the release binary, downloaded with curl.
Nothing is installed here. The hashes are what the run records as the tool's source hash; if the source names a
``sha256`` the artifact must have it, or this fails. Runs as the unprivileged user, network through the sidecar.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

DIST = "/work/env/dist"


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    source = json.loads(sys.argv[1])
    os.makedirs(DIST, exist_ok=True)
    if "pypi" in source:
        argv = [sys.executable, "-m", "pip", "download", "--no-deps", "--disable-pip-version-check", "--no-cache-dir", "-d", DIST,
                f"{source['pypi']}=={source['version']}"]  # fmt: skip
    elif "npm" in source:
        argv = ["/usr/local/bin/npm", "pack", f"{source['npm']}@{source['version']}", "--pack-destination", DIST, "--ignore-scripts"]
    elif "url" in source:
        argv = ["/usr/bin/curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https", "--output",
                os.path.join(DIST, os.path.basename(source["url"]) or "artifact"), source["url"]]  # fmt: skip
    else:
        print(json.dumps({"ok": False, "error": "unknown source"}))
        return 4
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LD_", "PYTHON"))}
    env.update({"HOME": "/work/env/home", "npm_config_cache": "/tmp/npm-cache", "npm_config_update_notifier": "false"})
    os.makedirs(env["HOME"], exist_ok=True)
    proc = subprocess.run(argv, env=env, cwd=DIST, capture_output=True, text=True, timeout=1500)
    if proc.returncode != 0:
        print(json.dumps({"ok": False, "error": (proc.stderr or proc.stdout)[-800:], "command": argv}))
        return 5
    files = {name: sha256(os.path.join(DIST, name)) for name in sorted(os.listdir(DIST)) if os.path.isfile(os.path.join(DIST, name))}
    wanted = source.get("sha256")
    ok = bool(files) and (wanted is None or wanted in files.values())
    print(json.dumps({"ok": ok, "files": files, "expected_sha256": wanted, "command": argv,
                      "error": None if ok else "no artifact, or its sha256 is not the one the recipe pins"}))
    return 0 if ok else 4


if __name__ == "__main__":
    sys.exit(main())
