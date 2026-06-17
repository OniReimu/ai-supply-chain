# Corpus Manifest

`MANIFEST.csv` lists every GitHub repository referenced by the derived data in this
package, so the raw sources can be re-fetched independently. Each row is one repository
with its GitHub URL, star count (where recorded), and membership flags for the samples it
belongs to.

## Columns
| Column | Meaning |
|--------|---------|
| `full_name` | GitHub `owner/repo`. |
| `html_url` | `https://github.com/<full_name>`. |
| `stars` | Stargazer count at collection time (Tier-B repositories). |
| `tier_b` | In the 1,000-repository card-enriched Tier-B corpus. |
| `typing` | Has a four-type repository-typing label (`data/h1_repo_typing_v1/labels.csv`). |
| `card_code_91` | In the 91-repository card–code divergence benchmark. |
| `typed_100` | In the typed-100 SBOM-tool-recall ground truth. |
| `non_ai_control` | In the non-AI Python OSS control. |

A repository may carry more than one flag (the flags record sample membership, not
mutually exclusive groups).

## Counts
- 1,083 unique repositories.
- Tier-B AI corpus: 1,000 (each with a typing label).
- Card–code divergence benchmark: 91.
- Typed-100 tool-recall ground truth: 100.
- Non-AI Python OSS control: 91 (the manual and expansion-crawl repositories whose derived
  metrics are bundled here).

## Snapshot caveat (important for re-fetching)
Per-repository commit SHAs were **not** recorded during collection, so re-cloning a
repository today returns its current `HEAD`, which may differ from the snapshot analyzed
in the paper. The **frozen snapshot** used for every result in the paper is the *derived
data already included* in `data/` (e.g., `tier_b/derived_round12_full/repo_metrics.jsonl`,
the card–code pairs and labels, the tool-recall metrics). To reproduce the paper's numbers
exactly, run the analysis on the included derived data (see `README.md` §4); the manifest
is provided so reviewers can re-fetch the raw repositories and re-run the full pipeline
(`README.md` §5) if desired.

## Scope
This manifest covers the repositories behind the substantive RQ1–RQ4 results (Tier-B,
the samples drawn from it, and the non-AI control). The 2,000-repository Tier-A breadth
screen (used only as a coarse prevalence anchor) is re-derivable from the crawler search
queries in `crawler/`; its raw clones are not bundled.
