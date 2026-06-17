# Phase 1 Runbook (main-v2 only)

This runbook records deterministic commands for Phase 1 experiments.

## Scope

- Paper file under revision: `ai_supply_chain/paper/main-v2.tex`
- Do **not** edit `main.tex` during this phase.

## Environment

- Python commands should run with `uv`:
  - `UV_CACHE_DIR=/tmp/uv-cache uv run python ...`
- Required env:
  - `GITHUB_TOKEN`
  - `FIRECRAWL_API_KEY` (not required for caps sensitivity, required for card scraping workflows)

## Fixed seeds and samples

- Caps sensitivity sample seed: `20260324`
- Caps sensitivity sample size: `100`
- Sample file:
  - `ai_supply_chain/paper/data/caps_sensitivity/sample_repos_100.txt`

## Phase 1.A Caps Sensitivity

### 1) Prepare fixed sample

```bash
UV_CACHE_DIR=/tmp/uv-cache uv run python ai_supply_chain/paper/run_caps_sensitivity.py --prepare-only
```

### 2) Run capped baseline (12/3)

```bash
UV_CACHE_DIR=/tmp/uv-cache uv run python ai_supply_chain/paper/run_caps_sensitivity.py \
  --mode cap12 \
  --repo-timeout-seconds 240
```

### 3) Run medium cap (50/50)

```bash
UV_CACHE_DIR=/tmp/uv-cache uv run python ai_supply_chain/paper/run_caps_sensitivity.py \
  --mode cap50 \
  --repo-timeout-seconds 240
```

### 4) Run no-cap

```bash
UV_CACHE_DIR=/tmp/uv-cache uv run python ai_supply_chain/paper/run_caps_sensitivity.py \
  --mode nocap \
  --repo-timeout-seconds 240
```

### 5) Outputs

- Per-mode raw/derived:
  - `ai_supply_chain/paper/data/caps_sensitivity/<mode>/raw`
  - `ai_supply_chain/paper/data/caps_sensitivity/<mode>/derived`
- Per-mode summary:
  - `ai_supply_chain/paper/data/caps_sensitivity/<mode>/summary.json`
- Combined summary:
  - `ai_supply_chain/paper/data/caps_sensitivity/caps_sensitivity_summary.csv`
- LaTeX table:
  - `ai_supply_chain/paper/tables/caps_sensitivity_table.tex`

## Phase 1 writing integration target (after data complete)

- Main section:
  - `main-v2.tex` Study Design + RQ1 baseline robustness paragraph
- Appendix:
  - full per-class deltas and failure cases
