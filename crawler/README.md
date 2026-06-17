# `ai_supply_chain` Crawler

This crawler is built for the experiment layer of the AI supply chain paper.

It is intentionally:

- API-first,
- repository-centric,
- Firecrawl-enabled for webpage collection,
- and focused on dependency-bearing artifacts rather than arbitrary web scraping.

For the ICSE redesign, the main-study path should use uncapped collection plus typed dependency-edge export rather than the older shallow pilot defaults.

## What It Does

The current scaffold can:

- search GitHub repositories,
- fetch repository metadata,
- walk a repository's default-branch tree,
- download dependency-relevant files,
- extract dependency signals from manifests and source files,
- optionally enrich Hugging Face model and dataset identifiers,
- optionally scrape Hugging Face model cards and dataset cards during repository collection,
- derive structured card summaries such as linked datasets, linked models, tasks, papers, section presence, and dataset link roles,
- aggregate collected repository outputs into paper-ready summary files,
- scrape single pages with Firecrawl,
- map site URLs with Firecrawl,
- and start/poll Firecrawl crawl jobs.

## What It Does Not Do Yet

It does not yet:

- build the full heterogeneous dependency graph,
- or run browser automation by itself.

Browser automation should be used only as a fallback when API data is insufficient.

## Environment Variables

Optional:

- `GITHUB_TOKEN`
- `HF_TOKEN`
- `FIRECRAWL_API_KEY`

If `GITHUB_TOKEN` is not set, GitHub collection will still work but with stricter rate limits.
The script will automatically read a root-level `.env` if present.
For repository-scale collection, `GITHUB_TOKEN` is strongly recommended.

## Basic Usage

Search for candidate repositories:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py search-github \
  --query "language:Python stars:>50 pushed:>2025-01-01 transformers OR openai OR anthropic" \
  --per-page 25 \
  --pages 2 \
  --output ai_supply_chain/paper/data/raw/repo_candidates.jsonl
```

Build a large-scale Tier-A candidate pool from a reproducible query spec:

```bash
python3 ai_supply_chain/crawler/build_candidate_pool.py \
  --spec-file ai_supply_chain/paper/data/tier_a/query_specs_round1.json \
  --output-dir ai_supply_chain/paper/data/tier_a/candidate_pool_round1 \
  --merged-output ai_supply_chain/paper/data/tier_a/candidate_pool_round1/candidates_merged.jsonl
```

Build a supplementary candidate pool from Firecrawl GitHub discovery:

```bash
python3 ai_supply_chain/crawler/build_candidate_pool_firecrawl.py \
  --spec-file ai_supply_chain/paper/data/tier_a/firecrawl_query_specs_round1.json \
  --output-dir ai_supply_chain/paper/data/tier_a/firecrawl_candidate_pool_round1 \
  --merged-output ai_supply_chain/paper/data/tier_a/firecrawl_candidate_pool_round1/candidates_merged.jsonl
```

Merge main GitHub and Firecrawl supplementary pools:

```bash
python3 ai_supply_chain/crawler/merge_candidate_pools.py \
  --pool github_main=ai_supply_chain/paper/data/tier_a/candidate_pool_round1/candidates_merged.jsonl \
  --pool firecrawl_discovery=ai_supply_chain/paper/data/tier_a/firecrawl_candidate_pool_round1/candidates_merged.jsonl \
  --output ai_supply_chain/paper/data/tier_a/combined_candidate_pool_round1/candidates_merged.jsonl \
  --summary-output ai_supply_chain/paper/data/tier_a/combined_candidate_pool_round1/candidate_pool_summary.json
```

Collect dependency-bearing signals for a single repository:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py collect-repo \
  --repo owner/name \
  --firecrawl-model-cards \
  --firecrawl-dataset-cards \
  --output ai_supply_chain/paper/data/raw/repos/owner__name.json
```

Collect a locally cloned repository without using the GitHub file-contents API:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py collect-local-repo \
  --repo-name owner/name \
  --repo-path /path/to/local/clone \
  --full-scan \
  --skip-hf-enrichment \
  --firecrawl-backend off \
  --output ai_supply_chain/paper/data/raw/repos/owner__name.local.json
```

Collect a repository in main-study mode with uncapped source scanning and uncapped Hugging Face enrichment:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py collect-repo \
  --repo owner/name \
  --full-scan \
  --full-hf-enrichment \
  --firecrawl-model-cards \
  --firecrawl-dataset-cards \
  --output ai_supply_chain/paper/data/raw/repos/owner__name.json
```

Collect from a list of repositories:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py collect-batch \
  --repos-file ai_supply_chain/paper/data/raw/repo_candidates.jsonl \
  --firecrawl-model-cards \
  --firecrawl-dataset-cards \
  --output-dir ai_supply_chain/paper/data/raw/repos
```

Run the Tier-A coarse scan without Firecrawl or HF enrichment:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py collect-batch \
  --repos-file ai_supply_chain/paper/data/tier_a/candidate_pool_round1/candidates_merged.jsonl \
  --max-source-files 40 \
  --skip-hf-enrichment \
  --firecrawl-backend off \
  --skip-existing \
  --continue-on-error \
  --output-dir ai_supply_chain/paper/data/tier_a/raw_repos_round1
```

For long-running large-scale batches, `--skip-existing` and `--continue-on-error` are recommended so interrupted runs can resume and individual repository failures do not kill the entire batch.

Aggregate collected repository outputs:

```bash
python3 ai_supply_chain/crawler/aggregate_repo_metrics.py \
  --input-dir ai_supply_chain/paper/data/raw/repos \
  --output-dir ai_supply_chain/paper/data/derived
```

Prepare a stratified validation sample for manual gold-set annotation:

```bash
python3 ai_supply_chain/crawler/prepare_validation_sample.py \
  --derived-dir ai_supply_chain/paper/data/derived \
  --output-dir ai_supply_chain/paper/data/validation_sample \
  --per-type 25 \
  --file-sample-size 50
```

Scrape a single page with Firecrawl:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py firecrawl-scrape \
  --url https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct \
  --formats markdown html links \
  --output /tmp/firecrawl_scrape_llama31.json
```

If the URL is a Hugging Face model or dataset page, the output will also include an `analysis` block.

Map a site before targeted scraping:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py firecrawl-map \
  --url https://huggingface.co \
  --search "datasets" \
  --limit 50 \
  --output /tmp/firecrawl_map_hf.json
```

Start a site crawl job:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py firecrawl-crawl \
  --url https://docs.firecrawl.dev \
  --limit 20 \
  --formats markdown links \
  --output /tmp/firecrawl_crawl_job.json
```

Poll a crawl job:

```bash
python3 ai_supply_chain/crawler/github_hf_crawler.py firecrawl-crawl-status \
  --job-id YOUR_JOB_ID \
  --output /tmp/firecrawl_crawl_status.json
```

## Suggested Experimental Flow

1. Search GitHub for candidate AI repositories.
2. Run batch collection to extract artifact signals from repository files.
3. Let `collect-repo` or `collect-batch` automatically scrape Hugging Face model cards and dataset cards through Firecrawl.
4. Normalize outputs into the later dependency graph pipeline.

The repository JSON now includes:

- `collection_config`
- `file_signals[*]`
- `dependency_evidence[*]`
- `dependency_edges.repository_edges[*]`
- `dependency_edges.artifact_card_edges[*]`
- `dependency_graph_summary`
- `hf_enrichment.models[*].summary`
- `hf_enrichment.datasets[*].summary`
- `hf_enrichment.model_cards[*].analysis`
- `hf_enrichment.dataset_cards[*].analysis`
- `hf_enrichment.card_summary`

The collection caps now work like this:

- `--max-source-files N`: cap source scanning at `N`
- `--max-hf-items N`: cap HF enrichment/card scraping at `N`
- `--max-source-files 0`: remove the source-file cap
- `--max-hf-items 0`: remove the HF artifact cap
- `--full-scan`: shorthand for uncapped source scanning
- `--full-hf-enrichment`: shorthand for uncapped HF enrichment
- `--skip-hf-enrichment`: skip Hugging Face API enrichment and card scraping entirely

`dependency_edges.repository_edges` deduplicates repo-to-artifact edges and records:

- `relation`
- `target_type`
- `target_id`
- `evidence_count`
- `evidence_paths`
- `source_kinds`
- `evidence_fields`

`dependency_evidence` stores file-level observations for later validation and error analysis.

When GitHub API rate limits are tight, prefer:

1. `git clone --depth 1 ...`
2. `collect-local-repo`

This preserves the same extraction schema while avoiding per-file REST API calls.

Card analysis now separates linked datasets into:

- `training_dataset_ids`
- `evaluation_dataset_ids`
- `other_dataset_ids`
- `dataset_link_roles`

The aggregation step writes:

- `ai_supply_chain/paper/data/derived/summary.json`
- `ai_supply_chain/paper/data/derived/baseline_comparison.json`
- `ai_supply_chain/paper/data/derived/repo_metrics.jsonl`
- `ai_supply_chain/paper/data/derived/card_metrics.jsonl`
- `ai_supply_chain/paper/data/derived/repository_edges.jsonl`
- `ai_supply_chain/paper/data/derived/artifact_card_edges.jsonl`
- `ai_supply_chain/paper/data/derived/validation_file_rows.jsonl`
- `ai_supply_chain/paper/data/derived/validation_candidates.jsonl`

`baseline_comparison.json` is the main package-only vs artifact-aware comparison output. It quantifies:

- how often package-only analysis has a blind spot,
- how often that blind spot includes behavior-defining artifacts,
- which artifact types are missed most often,
- and which repositories have the largest non-package dependency surface.

`validation_file_rows.jsonl` and `validation_candidates.jsonl` are annotation-ready exports for building a gold set:

- `validation_file_rows.jsonl`: one row per scanned file with artifact-signal flags
- `validation_candidates.jsonl`: one row per positive detection with blank gold-label fields

`prepare_validation_sample.py` converts those into a manageable annotation package:

- `validation_sample/manifest.json`
- `validation_sample/positive_candidates.jsonl`
- `validation_sample/positive_candidates.csv`
- `validation_sample/file_slices.jsonl`
- `validation_sample/file_slices.csv`

For the current fast-subset recollection, see:

- `ai_supply_chain/paper/data/validation_protocol.md`

After human annotation, score the labeled package with:

```bash
python3 ai_supply_chain/crawler/score_validation_annotations.py \
  --validation-dir ai_supply_chain/paper/data/validation_sample_validation_fast_v2 \
  --output ai_supply_chain/paper/data/validation_sample_validation_fast_v2/annotation_summary.json
```

## When To Use Firecrawl

Use Firecrawl when you need:

- clean markdown from dynamic pages,
- site URL discovery before scraping,
- model card or dataset card capture,
- page-level metadata not exposed well enough through APIs,
- small-to-medium website crawls for dependency-relevant docs.

Keep GitHub and Hugging Face official APIs for structured metadata. Firecrawl should complement them, not replace them.

## Backend Selection

The Firecrawl-enabled commands accept:

- `--backend auto`
- `--backend cli`
- `--backend api`

`auto` is the default and will prefer the installed `firecrawl` CLI when available.
