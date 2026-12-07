"""Write the regular files under one directory as a tar stream on stdout.

    export_trace.py <root> <per-file cap in bytes> <aggregate cap in bytes> <max files>

Runs in a container with no network and the volume mounted read-only. The volume may have been written by
untrusted code, so nothing here trusts a file's reported size:

* symbolic links, FIFOs, sockets and devices are not exported;
* a sparse file (fewer allocated blocks than its length needs) is not exported: on the host its holes would
  become real zeros;
* a file above the per-file cap is not exported; the export stops when the aggregate cap or the file count is
  reached;
* exactly as many bytes as were announced are written for each file.

Each skipped path is named on stderr as ``skipped <reason> <path>``. The receiving side enforces the same caps
again on what actually arrives.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tarfile
from typing import Any


def _skip(reason: str, rel: str, **extra: Any) -> None:
    rec = {"reason": reason, "path": rel, "skipped": f"skipped {reason}", **extra}
    sys.stderr.buffer.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stderr.buffer.flush()


def main() -> int:
    root, file_cap, total_cap, max_files = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    total = count = 0
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for parent, dirs, files in os.walk(root, followlinks=False):
            dirs.sort()
            for name in sorted(files) + [d for d in dirs if os.path.islink(os.path.join(parent, d))]:
                path = os.path.join(parent, name)
                rel = os.path.relpath(path, root)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    _skip("not_regular", rel)
                    continue
                if st.st_blocks * 512 + 4096 < st.st_size:
                    _skip("sparse", rel, size=st.st_size, allocated=st.st_blocks * 512)
                    continue
                if st.st_size > file_cap:
                    _skip("over_file_cap", rel, size=st.st_size)
                    continue
                if total + st.st_size > total_cap or count >= max_files:
                    _skip("over_total_cap", rel)
                    continue
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except OSError as exc:
                    _skip("unreadable", rel, errno=exc.errno)
                    continue
                info = tarfile.TarInfo(rel)
                info.size, info.mtime, info.mode = st.st_size, st.st_mtime, 0o644
                with os.fdopen(fd, "rb") as fh:
                    tar.addfile(info, _Exactly(fh, st.st_size))
                total += st.st_size
                count += 1
    return 0


class _Exactly:
    """Reads at most ``size`` bytes and pads with zeros if the file shrank meanwhile, so the tar stays well-formed."""

    def __init__(self, fh, size: int) -> None:
        self._fh, self._left = fh, size

    def read(self, n: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        n = self._left if n < 0 else min(n, self._left)
        data = self._fh.read(n)
        if len(data) < n:
            data += b"\0" * (n - len(data))
        self._left -= len(data)
        return data


if __name__ == "__main__":
    sys.exit(main())
