"""Shared helpers for the analyses (read-only on inputs)."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
AR = HERE.parent
RESULTS = HERE / "results.json"
SEED = 20261020
NBOOT = 2000


def save(key, obj):
    d = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    d[key] = obj
    RESULTS.write_text(json.dumps(d, indent=2, sort_keys=False, default=str) + "\n")


def rel(p):
    return str(Path(p).resolve().relative_to(AR))


def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return [None, None]
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]
