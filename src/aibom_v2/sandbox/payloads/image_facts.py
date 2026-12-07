"""Facts about the scenario image this runs in, for the image tests: users, privileged files, tool versions.

Walks the root filesystem (not the mounted volumes) and lists regular files with a setuid or setgid bit and files
carrying a file capability (the ``security.capability`` extended attribute). Prints JSON.
"""

import json
import os
import platform
import pwd
import shutil
import stat
import subprocess
import sys

SKIP = ("/proc", "/sys", "/dev", "/work", "/trace", "/src", "/tmp", "/opt/aibom")


def first_line(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout.splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc!r}"


def main() -> int:
    setid, filecaps, scanned = [], [], 0
    for root, dirs, files in os.walk("/", followlinks=False):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP]
        for name in files:
            path = os.path.join(root, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                continue
            if not stat.S_ISREG(mode):
                continue
            scanned += 1
            if mode & (stat.S_ISUID | stat.S_ISGID):
                setid.append(path)
            try:
                os.getxattr(path, "security.capability", follow_symlinks=False)
                filecaps.append(path)
            except OSError:
                pass  # ENODATA: no file capability (or the attribute cannot exist on this filesystem)
    status = dict(line.split(":", 1) for line in open("/proc/self/status", encoding="ascii") if ":" in line)
    runner = pwd.getpwnam("runner")
    facts = {
        "python": platform.python_version(),
        "python_executable": sys.executable,
        "strace": first_line(["/usr/bin/strace", "-V"]),
        "git": first_line(["/usr/bin/git", "--version"]),
        "curl": first_line(["/usr/bin/curl", "--version"]),
        "uv": first_line(["/usr/local/bin/uv", "--version"]),
        "pip": first_line([sys.executable, "-m", "pip", "--version"]),
        "debian": open("/etc/debian_version", encoding="ascii").read().strip(),
        "runner": {"uid": runner.pw_uid, "gid": runner.pw_gid, "home": runner.pw_dir, "shell": runner.pw_shell},
        "users_with_uid_10001": [u.pw_name for u in pwd.getpwall() if u.pw_uid == 10001],
        "login_users": sorted(u.pw_name for u in pwd.getpwall() if u.pw_uid >= 1000 and u.pw_name != "nobody"),
        "whoami": {"uid": os.getuid(), "gid": os.getgid()},
        "sudo": shutil.which("sudo"),
        "setuid_setgid_files": sorted(setid),
        "file_capability_files": sorted(filecaps),
        "regular_files_scanned": scanned,
        "seccomp": status["Seccomp"].strip(),
        "no_new_privs": status["NoNewPrivs"].strip(),
        "cap_eff": status["CapEff"].strip(),
        "git_hooks_path": first_line(["/usr/bin/git", "config", "--system", "core.hooksPath"]),
        "mount_points": {p: "%d:%o" % (os.stat(p).st_uid, stat.S_IMODE(os.stat(p).st_mode)) for p in ("/work/env", "/work/hf", "/work/repo", "/src", "/trace")},
    }
    json.dump(facts, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
