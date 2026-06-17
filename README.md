# Replication Package: *Declared vs. Loaded: How AI Cards Mislead Supply Chain Audits*

Anonymous replication package for the ICSE 2027 Research Track submission. It contains
the analysis code, the released datasets, and instructions to regenerate every table and
figure in the paper. The package is anonymized for double-anonymous review and contains
no author-identifying information.

The paper studies the **AI software supply chain**: it shows that an AI repository's
observable dependencies split into two layers — an **execution-context layer** (runtime,
workflow) that generic tooling already covers, and an **identity layer** (model, dataset,
service, card) that no SBOM tool spans and whose card declarations diverge from the code
that loads them. The four research questions are abbreviated **RQ1–RQ4** throughout, exactly
as in the paper.

---

## 1. What is included

| Path | Contents |
|------|----------|
| `scripts/` | All analysis, extraction, and figure/table-generation code (Python). |
| `crawler/` | The repository/HuggingFace data-collection code (for re-collection from scratch). |
| `data/` | The **derived datasets** the analysis reads: the card–code divergence benchmark, the typed dependency dataset, typing labels, audit tables, and tool-recall metrics. |
| `requirements.txt` | Python dependencies. |
| `MANIFEST.csv`, `MANIFEST.md` | Every corpus repository (GitHub URL + sample-membership flags) for re-fetching raw sources; see `MANIFEST.md` for the snapshot caveat. |

**Released datasets** (the paper's data contributions):
- **Card–code divergence benchmark** — `data/h3_card_code_divergence/full/` (the 91-repository,
  848-pair sample with pre-registered labels: `pairs.jsonl`, `labels_final.csv`, `sample_91.csv`).
- **Typed dependency dataset** — `data/tier_b/derived_round12_full/repo_metrics.jsonl`
  (per-repository typed artifact records) and `artifact_card_edges.jsonl` (typed edges).
- **Repository-typing labels** — `data/h1_repo_typing_v1/` (four-type labels + the
  three-annotator validation sample).
- **Tool-recall metrics** — `data/tool_baseline_*/` and `data/h4_ai_native_baselines/`
  (per-class recall with Wilson CIs).

## 2. What is intentionally NOT included

- **Raw third-party repository clones and SBOM scan caches** (multiple GB). The analysis
  reads only the small *derived* metrics, which are included, so the paper's results
  regenerate without them. To re-run the pipeline from raw inputs, see Section 5.
- The paper LaTeX sources, and HPC/batch (PBS) job scripts.

---

## 3. Setup

Requires **Python 3.9+**. Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
uv venv && source .venv/bin/activate
uv pip install -r requirements.txt
```

or with plain `pip`:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

All commands below are run from the repository root. Scripts resolve their data paths
relative to that root, so no configuration is needed to reproduce results from the
included data. Figures are written to `./paper/figures/<name>/` and regenerated tables to
`./paper/tables/` (both auto-created on first run).

API tokens are only needed for *re-collection* (Section 5), not for reproducing results.
When needed they are read from the environment (`GITHUB_TOKEN`, `HF_TOKEN`,
`OPENAI_API_KEY`, `OPENROUTER_API_KEY`); set your own — none are bundled.

---

## 4. Reproducing the paper's results

Each command reads the included derived data and writes a figure or prints/saves a table.

### RQ1 — the dependency signature and the two layers
```bash
python scripts/run_h1_logistic_regression.py      # per-type logistic regression (RQ1 regression table)
python scripts/run_h1_sensitivity.py              # pre-registered sensitivity analyses S1–S5
python scripts/analyze_non_ai_control_n100.py     # AI vs non-AI Python OSS control
python scripts/generate_h1_exec_context_figure.py # Fig: per-type execution-context vs identity
python scripts/generate_cooccurrence_figure.py    # Fig: artifact-class co-occurrence lift
```

### RQ2 — scan-budget sensitivity (non-plateau)
```bash
python scripts/analyze_h2_scan_cost.py            # delta-pkg trajectory and scan cost
python scripts/compute_h2_precision.py            # two-annotator marginal-discovery precision audit
python scripts/generate_h2_figure.py              # Fig: scan-budget sensitivity
```

### RQ3 — card–code divergence (centerpiece)
```bash
python scripts/analyze_h3_divergence_mechanism.py # divergence rates by unit/type/direction
python scripts/h3_temporal_sensitivity.py         # four-window temporal-alignment sensitivity
python scripts/analyze_dynamic_loading.py         # worst-case dynamic-loading audit
python scripts/generate_h3_tables.py              # RQ3 tables
python scripts/generate_h3_figure.py              # Fig: divergence bar + per-type Venn
```

### RQ4 — SBOM-tool recall and AI-native baselines
```bash
python scripts/compute_h4_wilson_cis.py           # per-class recall with Wilson 95% CIs
python scripts/analyze_h4_typed100_recall.py      # typed-100 recall analysis
python scripts/analyze_service_usage.py           # service-usage audit
python scripts/generate_h4_recall_bars.py         # Fig: per-class recall bars
```

### Extractor validation
```bash
python scripts/h5_compute_kappa_precision.py      # inter-annotator kappa + extractor precision
```

The typing rubric and prompt used for RQ1 classification are in
`scripts/repo_typing_prompt.yaml` and `scripts/h5_rubric.md`; the phase-by-phase pipeline
order is in `scripts/RUNBOOK_PHASE1.md`.

---

## 5. Re-running the full pipeline from raw inputs (optional)

To rebuild the derived data from scratch (instead of using the included derived files):

1. Set `GITHUB_TOKEN` and `HF_TOKEN` in your environment.
2. Collect the corpus with `crawler/` (see `crawler/README.md`): `build_candidate_pool*.py`
   → `github_hf_crawler.py` → `aggregate_repo_metrics.py`.
3. Run the extraction and analysis scripts in the order documented in
   `scripts/RUNBOOK_PHASE1.md`.

The exact repositories analyzed are listed in `MANIFEST.csv` (with GitHub URLs and
sample-membership flags); `MANIFEST.md` explains the snapshot caveat. Raw repository
clones are re-fetched by the crawler; they are not bundled here because of their size
(multiple GB).

---

## 6. Notes

- **Annotator labels.** The repository-typing validation uses three annotators: a
  frozen-prompt model, a rule-based heuristic (`rin_*` columns), and an independent model
  under rubric-only prompting (`codex_*` / `annot3_*` columns). These are pseudonymous
  labels, consistent with the paper.
- **Third-party data.** `data/` contains metadata and short README excerpts crawled from
  public GitHub/HuggingFace repositories; any contact details appearing inside those
  excerpts belong to the third-party repositories, not to the authors.
- Random seeds and exact tool versions/invocations are recorded alongside the relevant
  scripts and derived-data summaries.
