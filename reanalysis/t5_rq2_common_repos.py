"""RQ2 per-class prevalence across five scan budgets on common repositories.

Reads data/reanalysis_inputs/caps_metrics.jsonl. The delta metric is
package_only_vs_artifact_aware_delta; bootstrap resampling is by repository."""
import json
from pathlib import Path

import numpy as np

from _common import AR, NBOOT, SEED, rel, save

MODES = ["cap12", "cap25", "cap50", "cap100", "nocap"]
CLS = ["models", "datasets", "services", "cards", "runtime", "workflows", "packages"]
INPUTS = AR / "data/reanalysis_inputs/caps_metrics.jsonl"
rows = [json.loads(line) for line in open(INPUTS)]
data = {m: {r["full_name"]: r for r in rows if r["mode"] == m} for m in MODES}
common = sorted(set.intersection(*(set(d) for d in data.values())))
n = len(common)


def shape(seq):
    steps = np.diff(seq)
    if all(s > 0 for s in steps):
        return "rises at every step"
    if all(s == 0 for s in steps):
        return "flat"
    if any(s < 0 for s in steps):
        return "declines at " + ", ".join(f"{MODES[i]}->{MODES[i+1]}" for i, s in enumerate(steps) if s < 0) + \
               ("; plateaus at " + ", ".join(f"{MODES[i]}->{MODES[i+1]}" for i, s in enumerate(steps) if s == 0) if any(s == 0 for s in steps) else "")
    return "non-decreasing; plateaus at " + ", ".join(f"{MODES[i]}->{MODES[i+1]}" for i, s in enumerate(steps) if s == 0)


per_class = {}
for c in CLS:
    ks = [sum(bool(data[m][r].get(f"uses_{c}")) for r in common) for m in MODES]
    per_class[c] = {"k_per_mode": dict(zip(MODES, ks)), "rate_per_mode": dict(zip(MODES, [round(k / n, 4) for k in ks])), "shape": shape(ks)}

rng = np.random.default_rng(SEED)
D = np.array([[float(data[m][r].get("package_only_vs_artifact_aware_delta") or 0.0) for m in MODES] for r in common])
idx = rng.integers(0, n, (NBOOT, n))
bm = D[idx].mean(1)
delta = {m: {"mean": round(float(D[:, j].mean()), 4),
             "ci95": [round(float(np.percentile(bm[:, j], 2.5)), 4), round(float(np.percentile(bm[:, j], 97.5)), 4)]}
         for j, m in enumerate(MODES)}
delta_shape = shape(list(D.mean(0).round(6)))
# per-repo monotonicity of the class set is not assumed: count repos whose delta decreases between consecutive modes
dec = {f"{MODES[j]}->{MODES[j+1]}": int((D[:, j + 1] < D[:, j]).sum()) for j in range(len(MODES) - 1)}
# lost detections: repo detected class at a smaller budget but not at the larger one
lost = {c: {f"{MODES[j]}->{MODES[j+1]}": sum(bool(data[MODES[j]][r].get(f"uses_{c}")) and not bool(data[MODES[j+1]][r].get(f"uses_{c}")) for r in common)
            for j in range(len(MODES) - 1)} for c in ["models", "datasets", "services"]}
save("T5", {
    "inputs": [rel(INPUTS)],
    "rows_per_mode": {m: len(d) for m, d in data.items()},
    "n_common": n,
    "per_class": per_class,
    "delta_pkg": delta, "delta_pkg_mean_shape": delta_shape,
    "repos_with_delta_decrease_between_modes": dec,
    "repos_losing_class_between_modes": lost,
    "bootstrap": f"repo resample, {NBOOT} replicates, seed {SEED}, percentile",
})
print(json.dumps(json.load(open(Path(__file__).with_name("results.json")))["T5"], indent=1))
