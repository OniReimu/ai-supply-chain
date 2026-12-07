"""Install only literal, available Debian name/version pairs; fail closed."""
import subprocess
import sys


def install(pins):
    requested = dict(pin.split("=", 1) for pin in pins)
    for name, version in requested.items():
        # apt-cache may itself use pattern matching. Never trust its exit status:
        # require an exact Package/Version record before invoking apt-get.
        output = subprocess.run(["apt-cache", "show", "--", name + "=" + version],
                                check=True, capture_output=True, text=True).stdout
        records = [dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line)
                   for stanza in output.split("\n\n")]
        if not any(r.get("Package") == name and r.get("Version") == version for r in records):
            raise RuntimeError("literal package/version unavailable: " + name + "=" + version)
    subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", "--", *pins], check=True)
    # Enumerate dpkg's database rather than passing names (dpkg also accepts patterns).
    output = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"],
                            check=True, capture_output=True, text=True).stdout
    for name, version in requested.items():
        matches = [line.split("\t") for line in output.splitlines() if line.split("\t")[0] == name]
        if matches != [[name, version, "install ok installed"]]:
            raise RuntimeError("installed package/version mismatch: " + name + "=" + version)


if __name__ == "__main__":
    install(sys.argv[1:])
