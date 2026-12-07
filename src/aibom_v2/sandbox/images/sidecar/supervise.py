"""PID 1 of the aibom sidecar after start-up: no capabilities, own uid.

The entry point started the address-set helper, the resolver and (in proxy
mode) mitmdump as children of this process id before it exec'd into this
program. If any of them exits, the sidecar exits non-zero: a sidecar with a
missing component is an instrument failure, and the harness watches for it.
"""

from __future__ import annotations

import os
import signal
import sys


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        pid, status = os.wait()
    except ChildProcessError:
        print("supervise: no children", file=sys.stderr, flush=True)
        return 70
    print(f"supervise: child {pid} exited with status {os.waitstatus_to_exitcode(status)}", file=sys.stderr, flush=True)
    return 71


if __name__ == "__main__":
    sys.exit(main())
