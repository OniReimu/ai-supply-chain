# Reproducing the analyses

Run these commands from the package root after installing `requirements.txt`:

```bash
python reanalysis/t1_cooccurrence.py
python reanalysis/t2_rq3_clustering.py
python reanalysis/t3_card_cap_sensitivity.py
python reanalysis/t4_tierA_nonenriched_vs_control.py
python reanalysis/t5_rq2_common_repos.py
python reanalysis/t6_rq4_raw_identity.py
python reanalysis/t7_rq3_805_anchor.py
python reanalysis/t8_type_split_excluding_cap.py
```

Each script writes its corresponding key in `reanalysis/results.json`. Run the
card-cap analysis before the type-split analysis, which reads that local result.
The co-occurrence script also writes `reanalysis/cooccurrence_fixed.pdf`.
All study inputs are under the package's `data/` directory. Network access, API
credentials, raw repository clones, and full tool output caches are unnecessary.
Bootstrap analyses use the seed and replicate count in `_common.py`.

| Script | Analysis | Inputs under `data/` |
|---|---|---|
| `t1_cooccurrence.py` | RQ1 class co-occurrence, card-set relationships, and toolkit comparison | Typing labels and Tier-B metrics |
| `t2_rq3_clustering.py` | RQ3 pooled and equal-repository rates, cluster intervals, and concentration sensitivity | Card–code labels, pairs, and sample |
| `t3_card_cap_sensitivity.py` | RQ3 divergence and direction after excluding repositories at the card cap | Labels, Tier-B counts, and projected collection configurations |
| `t4_tierA_nonenriched_vs_control.py` | RQ1 corpus membership, collection budgets, and control contrasts | Tier-B metrics, typing labels, control summary, and projected breadth/control metrics and configurations |
| `t5_rq2_common_repos.py` | RQ2 class prevalence and delta trajectories on repositories common to all budgets | Projected per-budget metrics |
| `t6_rq4_raw_identity.py` | RQ4 identity-component recall and provider-SDK package presence | Ground truth, Tier-B identifiers, recall summary, and projected tool identity fields |
| `t7_rq3_805_anchor.py` | RQ3 automated ecosystem counts and repository-level aggregation | Projected ecosystem counts/summary and the sample's alias map |
| `t8_type_split_excluding_cap.py` | RQ3 directional shares by repository type, including and excluding capped repositories | Sample and labels; local card-cap result |

## Compact input schema and provenance

`scripts/build_reanalysis_inputs.py` projects the full study data onto the fields
below. It preserves observed values, row order, component nesting, and absent
tool outputs. It does not compute recall, cap flags, contrasts, or bootstrap
statistics; those calculations remain in the analysis scripts. The existing
Tier-B metrics and card–code sample files are reused without duplication.

| File in `data/reanalysis_inputs/` | Source within the full data tree | Retained fields | Bytes |
|---|---|---|---:|
| `collection_configs.jsonl` | Tier-A/Tier-B raw crawler records and control raw records | Cohort; Tier-B filename stem; `collection_config` source/HF limits and HF mode, including missing configurations | 388453 |
| `tier_a_metrics.jsonl` | `tier_a/derived_top2000_full_exact/repo_metrics.jsonl` | `full_name`, the artifact-class `uses_*` flags | 372993 |
| `control_metrics.jsonl` | `non_ai_control/{manual30,expansion70,coarse}/derived/repo_metrics.jsonl` | Cohort, `full_name`, `uses_*`, stars for coarse selection, scan/enrichment modes | 34675 |
| `caps_metrics.jsonl` | `caps_sensitivity/{cap12,cap25,cap50,cap100,nocap}/derived/repo_metrics.jsonl` | Budget, `full_name`, `uses_*`, `package_only_vs_artifact_aware_delta` | 119711 |
| `tool_identity_fields.jsonl` | `tool_baseline_typed100/` tool outputs, restricted to its ground-truth repositories | Tool/repository keys; cdxgen component name, type, group, purl, bom-ref, nesting and service names; Trivy result type and package Name, ID and Identifier.PURL; Syft type keys; pip-audit status | 3558276 |
| `ecosystem_rows.jsonl` | `h3_card_code_divergence/ecosystem_wide/tier_b_1000_auto.jsonl` | Repository/type, total/divergent pairs, card/code artifact counts, both/card-only/code-only counts | 133058 |
| `ecosystem_summary.jsonl` | `h3_card_code_divergence/ecosystem_wide/summary.json` | `total_pairs` and `overall` summary | 113 |

The total is 4,607,279 bytes, below the 20 MB limit. The builder checks the total
before writing. These files contain projected evidence rather than full crawler
records, SBOMs, source files, or tool logs. For Syft the available evidence is
type keys, and for pip-audit it is output status; component identities cannot be
recovered from those summaries. SDK package presence is reported separately from
service-component emission.

## Rebuilding the compact inputs (optional)

This step requires the **complete original study data tree**, including the raw
crawler records, per-budget derived metrics, control records, and tool outputs.
The release data directory alone is insufficient. See root README §5 for the
collection pipeline and snapshot caveat. Paths are supplied by the caller:

```bash
python scripts/build_reanalysis_inputs.py \
  --source-data /path/to/full-study-data \
  --output-dir data/reanalysis_inputs
```

Re-collection from live repositories can produce a different snapshot. Use the
included compact inputs to reproduce the reported measurements.
