"""Install the Layer H bootstrap into every environment the build phase created (the ``.pth`` route).

Runs in a scenario container after the build phase as the unprivileged user, with no network and the bootstrap
mounted read-only at /opt/aibom/bootstrap. Every ``site-packages`` / ``dist-packages`` directory under /work/env
and /work/repo gets the package and its ``.pth`` through the bootstrap's own ``install_into``; so does the user
site of the image's interpreter (created if absent), which is how processes of the system Python are covered on a
read-only root filesystem. No interpreter of an environment is executed. Prints the list as JSON.

This file and ``Sandbox.install_bootstrap`` are the whole integration surface with the bootstrap package.
"""

import json
import os
import sys

sys.path.insert(0, "/opt/aibom/bootstrap")
from aibom_bootstrap.install import install_into  # noqa: E402

ROOTS = ["/work/env", "/work/repo"]
USER_SITE = f"/work/env/home/.local/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"


def main() -> int:
    os.makedirs(USER_SITE, exist_ok=True)
    targets = []
    for top in ROOTS:
        for root, dirs, _ in os.walk(top, followlinks=False):
            for name in list(dirs):
                path = os.path.join(root, name)
                if os.path.islink(path):
                    dirs.remove(name)
                elif name in ("site-packages", "dist-packages"):
                    dirs.remove(name)
                    targets.append(path)
                elif name == ".git":
                    dirs.remove(name)
    installed = [{"site_packages": t, "pth": install_into(t)} for t in sorted(targets)]
    json.dump(installed, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
