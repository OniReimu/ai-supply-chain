# Replication Package

Anonymous replication package for a paper under double-anonymous review. It contains
the analysis code, the released datasets, and instructions to reproduce the paper's
measurements. The package is anonymized for double-anonymous review and contains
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
| `reanalysis/` | RQ1–RQ4 analyses, execution instructions, `results.json`, and the co-occurrence figure. |
| `crawler/` | The repository/HuggingFace data-collection code (for re-collection from scratch). |
| `data/` | The **derived datasets** the analysis reads: the card–code divergence benchmark, the typed dependency dataset, typing labels, audit tables, and tool-recall metrics. |
| `data/reanalysis_inputs/` | Compact projections of collection configurations, breadth/control/budget metrics, tool identity fields, and ecosystem counts. |
| `requirements.txt` | Python dependencies. |
| `MANIFEST.csv`, `MANIFEST.md` | Every corpus repository (GitHub URL + sample-membership flags) for re-fetching raw sources; see `MANIFEST.md` for the snapshot caveat. |

**Released datasets** (the paper's data contributions):

- **Card–code divergence benchmark** — `data/h3_card_code_divergence/full/` (the 91-repository,
  848-pair labelled sample: `pairs.jsonl`, `labels_final.csv`, `sample_91.csv`).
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
- The paper LaTeX sources.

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
included data. The analyses below write `reanalysis/results.json` and
`reanalysis/cooccurrence_fixed.pdf`. Supporting figure/table scripts write under
`paper/figures/` and `paper/tables/`.

API tokens are only needed for *re-collection* (Section 5), not for reproducing results.
When needed they are read from the environment (`GITHUB_TOKEN`, `HF_TOKEN`,
`OPENAI_API_KEY`, `OPENROUTER_API_KEY`); set your own — none are bundled.

---

## 4. Reproducing the paper's results

Run the complete sequence in [reanalysis/README.md](reanalysis/README.md) to
regenerate every analysis key in `reanalysis/results.json`. Each command reads
the included derived data. The mapping below identifies the analyses for each RQ.

### RQ1 — the dependency signature and the two layers

The co-occurrence analysis covers 803 AI-typed repositories; model and dataset
references co-occur 2.79 times above chance. The corpus/control analysis reports
prevalence contrasts with and without card enrichment.

```bash
python reanalysis/t1_cooccurrence.py
python reanalysis/t4_tierA_nonenriched_vs_control.py
python scripts/generate_cooccurrence_figure.py  # paper/figures/cooccurrence/
```

### RQ2 — scan-budget sensitivity

On the 97 repositories common to all budgets, mean delta-pkg rises from 1.49
to 1.71. The analysis also reports per-class trajectories and bootstrap intervals.

```bash
python reanalysis/t5_rq2_common_repos.py
```

### RQ3 — card–code divergence (centerpiece)

The labelled sample has 77.7% pair-pooled divergence, with a repository-cluster
95% interval of [61.5%, 84.9%]. The analyses also report equal-repository rates,
card-cap sensitivity, the ecosystem measurement, and directional shares by type.

```bash
python reanalysis/t2_rq3_clustering.py
python reanalysis/t3_card_cap_sensitivity.py
python reanalysis/t7_rq3_805_anchor.py
python reanalysis/t8_type_split_excluding_cap.py
```

### RQ4 — SBOM-tool recall and AI-native baselines

Each classic tool has pooled identity recall 0/53, with Wilson 95% upper bound
0.068. The analysis distinguishes identity components from provider SDK packages.
AI-native baseline metrics are included under `data/h4_ai_native_baselines/`.

```bash
python reanalysis/t6_rq4_raw_identity.py
```

### Extractor validation

```bash
python scripts/h5_compute_kappa_precision.py      # inter-annotator kappa + extractor precision
```

The typing rubric and prompt used for RQ1 classification are in
`scripts/repo_typing_prompt.yaml` and `scripts/h5_rubric.md`.

---

## 5. Re-running the full pipeline from raw inputs (optional)

To rebuild the derived data from scratch (instead of using the included derived files):

1. Set `GITHUB_TOKEN` and `HF_TOKEN` in your environment.
2. Collect the corpus with `crawler/` (see `crawler/README.md`): `build_candidate_pool*.py`
   → `github_hf_crawler.py` → `aggregate_repo_metrics.py`.
3. Run `scripts/extract_h3_card_side.py` and `scripts/extract_h3_code_side.py`,
   then `scripts/resolve_h3_aliases.py`, `scripts/build_h3_pairs.py`, and
   `scripts/classify_h3_pairs.py` for the card–code benchmark. Each script documents
   its inputs and outputs. For scan-budget sensitivity, use
   `scripts/run_caps_sensitivity.py --prepare-only`, followed by separate runs with
   `--mode cap12`, `--mode cap50`, and `--mode nocap`.
4. With the complete study data tree available, build the compact analysis inputs:

   ```bash
   python scripts/build_reanalysis_inputs.py \
     --source-data /path/to/full-study-data \
     --output-dir data/reanalysis_inputs
   ```

   This preparation script requires the full raw crawler records and tool outputs
   as well as the per-repository derived metrics. It cannot run on the release
   data alone. The generated inputs are already included; normal reproduction
   starts with Section 4. The field-level provenance is documented in
   [reanalysis/README.md](reanalysis/README.md).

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
