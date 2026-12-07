# Replication package: What Do AI Bills of Materials Miss?

This package accompanies the ACM TOSEM article "What Do AI Bills of Materials Miss? Model and Dataset
Identities in Python Source Code and the Generators That Read It" (Guangsheng Yu, Tingting Bi, Qin Wang).

The `tosem` branch of https://github.com/OniReimu/ai-supply-chain holds this documentation, the code and the
paper floats. The complete package,
with all data and experiment records, is the file `tosem_replication_package.tar.gz` attached to release
v1.0.0 of the same repository. Every path and command below refers to the unpacked archive.

## The study in three sentences

From a simple random sample of public Python repositories with at least ten stars and a Hugging Face loading
call, two LLM annotators reconstruct, at frozen commits, which Hugging Face models and datasets each of the
89 analysed repositories loads (1,214 loading sites, 883 of them eligible), and an independent validator from
a third vendor and a 150-item blind human check verify these labels. Nine configurations of seven open-source
AIBOM generators and five SBOM controls are scored against the 95 relations whose identity is fixed by source,
and all 12,337 records they emit are audited. A deterministic AST baseline with local propagation within each
file is evaluated on the same repositories.

## Layout

The package keeps the repository-relative paths of the study, because the scripts locate their inputs
relative to the package root (`data/v2/...`, `experiments/...`, `architecture-review/...`). Run every
command below from the package root.

| Component | Paths |
|---|---|
| Source manifests and sampling | `data/v2/seart_frame/` (sampling-frame export from SEART-GHS, receipt, summary); `experiments/EXP-2026-005/frame/` (exclusions and their validation); `data/v2/exp005_study/drand.json` (public random beacon round used as seed); `data/v2/exp005_study/screen/` (screening journal, permutation); `data/v2/exp005_study/selected/` (selected repositories with frozen commit SHAs); `experiments/EXP-2026-005/{design.md,registration/,screen/}` |
| Codebook and annotation instrument | `experiments/EXP-2026-005/annotation/` (`codebook.v2.md`, prompts, schemas, runner, adapters, tests) |
| Annotation transcripts | `experiments/EXP-2026-005/annotation/.deployment/study-e5b58dbfb3ba43fd9b36c257bd52f33c/runs/<repo>/` (study) and `.../audit-1e3f2360c644492ca380cb657fbfe3d1/runs/<repo>/` (negative audit); `data/v2/exp005_study/annotation-*.log`, `negative-audit.results.json` |
| Reference inventories | `data/v2/exp005_study_analysis/reference/`, `reference.lock.json`; validator (V-H) forms and roles in `data/v2/exp005_study/vh/`, `data/v2/exp005_study_analysis/vh_roles_97/`, instrument in `experiments/EXP-2026-005/vh/` |
| Human check records | `experiments/EXP-2026-005/human_check/` (`sample.json`, returned forms in `returned/`, adjudication and results in `results/`, scripts) |
| Generators | `experiments/EXP-2026-005/generators/` (recipes, harness, images), `src/aibom_v2/sandbox/`, `data/v2/exp005_generators/images/runtime-spec.json`, `experiments/EXP-2026-005/prep/generator_*.md` |
| Raw generator outputs | `data/v2/exp005_local/study-1/<recipe>/<repo>/` (outputs, logs, run records); `data/v2/exp005_study/generator.outputs.jsonl` |
| Output audit | `data/v2/exp005_study_analysis/audit_*` |
| Analysis | `data/v2/exp005_study_analysis/` (frozen input bundle `bundle/`, `bundle_supp/`, outputs `analysis*/`); scripts in `experiments/EXP-2026-005/{pipeline,analysis}/` |
| AST baseline | `paper/tosem/scripts/ast_local_baseline.py`, `paper/tosem/scripts/ast_baseline_author_audit.jsonl`, `architecture-review/ast_baseline_results.{json,md}` |
| Paper float scripts and derived facts | `paper/tosem/scripts/`, `architecture-review/` |
| Tool census and execution pilot | `experiments/EXP-2026-002/` (census of AIBOM generators, eligibility), `experiments/EXP-2026-004/` (120-repository execution pilot: walk order and summary tables) |
| Reference copies of the paper floats | `paper_floats/tables/*.tex`, `paper_floats/figures/*.pdf` |
| Helper | `prepare_sources.py` (attaches third-party source trees, see below) |

`SHA256SUMS` lists every file. Check the unpacked copy with `shasum -a 256 -c SHA256SUMS`.

## Software

- Python 3.13 or 3.14 and [uv](https://docs.astral.sh/uv/) (we used uv 0.6.16). The analysis and
  human-check scripts use the standard library only.
- `jsonschema==4.26.0` and `matplotlib==3.11.2` for the pipeline (`experiments/EXP-2026-005/pipeline/pyproject.toml`);
  `make_revision_floats.py` also imports `numpy` (unpinned; we used 2.5.5). The commands below install these
  into a throw-away environment with `uv run --isolated --with ...`.
- `git` and network access only for fetching the third-party source trees.

## Regenerating the paper's tables and figures

| Paper float | Script | Inputs | Output |
|---|---|---|---|
| Table 2 (subjects), Table 3 (generators), Table 7 (recall), Table 8 (misses), Table 9 (output-audit causes), Table 12 (audit by type, appendix); Figure 3 (determination), Figure 4 (recall), Figure 5 (output audit) | `paper/tosem/scripts/make_revision_floats.py` | `architecture-review/{tosem_revision_facts,ast_baseline_results,failure-analysis}.json`, `data/v2/exp005_study_analysis/analysis/`, `analysis_supp/intervals.json`, `pipeline/tool_codes.json` | `paper/tosem/tables/{subjects,generators,recall,misses,audit_causes,audit_by_type}.tex`, `paper/tosem/figures/{rq1_determination,recall,rq3_audit}.pdf` |
| Table 5 (undetermined sites), Table 6 (binding) | `paper/tosem/scripts/make_results_floats.py` | `data/v2/exp005_study_analysis/` (analysis outputs, audit decisions, bundle) | `paper/tosem/tables/{undetermined,binding}.tex`; it also writes `audit.tex` (read by `make_case_analysis.py` as a cross-check) and an earlier `recall.tex`/`recall.pdf` that `make_revision_floats.py` replaces |
| Table 4 (human check, inline in Section 3) | `experiments/EXP-2026-005/human_check/{md_to_answers,analyze,review_md_to_csv,read_review,sensitivity}.py` | `human_check/returned/`, `human_check/sample.json` | `human_check/results/` |
| Table 10 (cause examples) | assembled by hand from `architecture-review/failure-analysis.md` (Part B4) | | `paper_floats/tables/cause_examples.tex` |
| AST baseline numbers (Table 7, Section 5) | `paper/tosem/scripts/ast_local_baseline.py` | analysis directory and the third-party source trees | `architecture-review/ast_baseline_results.json` |
| Miss and audit-cause analysis | `paper/tosem/scripts/make_case_analysis.py` | analysis directory, raw generator outputs, third-party source trees | `architecture-review/{failure-analysis.json,failure-analysis.md,facts-for-prose.md}` |

Figures 1 and 2, Tables 1 and 11 and Algorithms 1 and 2 are not derived from data and are not included.

### Steps that need no third-party source trees

Each command writes either to `regen/` or to the output paths listed above; compare with the shipped copies
(`diff`, `cmp`, or `shasum -a 256 -c SHA256SUMS` after the in-place steps).

```sh
mkdir -p regen

# 1. Analysis from the frozen input bundle (about 20 minutes). The registered coverage step exits with an
#    error by design (its manifest lacks sampling-fraction scenarios), so the command returns status 1;
#    step 6 supplies those scenarios post hoc.
uv run --isolated --no-project --python 3.13 --with jsonschema==4.26.0 --with matplotlib==3.11.2 \
  python experiments/EXP-2026-005/pipeline/run_analysis.py data/v2/exp005_study_analysis/bundle/manifest.json \
  --out regen/analysis
diff -r regen/analysis data/v2/exp005_study_analysis/analysis   # only the two audit.CAVEAT*.txt notes are extra

# 2. Supplementary intervals and validator (V-H) comparisons.
uv run --isolated --no-project --python 3.13 python experiments/EXP-2026-005/analysis/analyze.py \
  --manifest data/v2/exp005_study_analysis/bundle_supp/manifest.json intervals > regen/supp_intervals.json
cmp regen/supp_intervals.json data/v2/exp005_study_analysis/analysis_supp/intervals.json
for t in T01 T02 T03 T04 T05 T06 T07 T08 T09 T10 T11 T12 T13 T14 T15; do
  uv run --isolated --no-project --python 3.13 python experiments/EXP-2026-005/analysis/analyze.py \
    --manifest data/v2/exp005_study_analysis/bundle/manifest.json --tool $t vh > regen/vh_$t.json
  cmp regen/vh_$t.json data/v2/exp005_study_analysis/analysis_vh/vh_$t.json
done

# 3. Repackage the analysis bundle from the reference inventory, roles and locks (checks every hash).
A=data/v2/exp005_study_analysis
uv run --isolated --no-project --python 3.13 --with jsonschema==4.26.0 --with matplotlib==3.11.2 \
  python experiments/EXP-2026-005/pipeline/build_manifest.py --reference $A/reference \
  --repositories $A/inputs/repositories.json --adapted $A/inputs/adapted.jsonl \
  --generator-root data/v2/exp005_local/study-1 --out regen/bundle --human $A/inputs/human.json \
  --provenance $A/inputs/provenance.json --validation $A/inputs/validation.json --audit $A/inputs/audit.json \
  --exclusions $A/inputs/exclusions.json --adapters $A/inputs/adapters.json \
  --study-manifest $A/release/manifest.json --locks-dir $A/release
diff -r regen/bundle $A/bundle

# 4. Paper floats (run make_results_floats.py first; make_revision_floats.py last).
uv run --isolated --no-project --python 3.13 --with matplotlib==3.11.2 \
  python paper/tosem/scripts/make_results_floats.py
uv run --isolated --no-project --python 3.13 --with matplotlib==3.11.2 --with numpy \
  python paper/tosem/scripts/make_revision_floats.py
for t in subjects generators undetermined binding recall misses audit_causes audit_by_type; do
  cmp paper/tosem/tables/$t.tex paper_floats/tables/$t.tex
done
# The PDFs in paper/tosem/figures/ match paper_floats/figures/ except for the /CreationDate entry.

# 5. Human check (Table 4).
H=experiments/EXP-2026-005/human_check
mkdir -p regen/human_check/review
for n in 1 2; do
  uv run --isolated --no-project --python 3.13 python $H/md_to_answers.py --md $H/returned/标注_annotator_$n.md \
    --practice $H/returned/练习_annotator_$n.md --out regen/human_check/answers_annotator_$n.json
done   # equal to returned/answers_annotator_*.json except the exported_at timestamp
uv run --isolated --no-project --python 3.13 python $H/analyze.py --a $H/returned/answers_annotator_1.json \
  --b $H/returned/answers_annotator_2.json --out regen/human_check/agreement
uv run --isolated --no-project --python 3.13 python $H/review_md_to_csv.py \
  --md $H/returned/裁决_annotator_1_annotator_2.md --out regen/human_check/review_sheet_filled.csv
uv run --isolated --no-project --python 3.13 python $H/read_review.py --sheet $H/results/review_sheet_filled.csv \
  --out regen/human_check/review
uv run --isolated --no-project --python 3.13 python $H/sensitivity.py --out regen/human_check/sensitivity.json

# 6. Post-hoc coverage check, one scenario per run (31 to 42 minutes each; --scenario 0, 1 or 2).
uv run --isolated --no-project --python 3.13 python \
  data/v2/exp005_study_analysis/analysis_coverage_posthoc/run_coverage_posthoc.py \
  data/v2/exp005_study_analysis/bundle/manifest.json regen/coverage_scenario0.json --scenario 0
# The regenerated file equals the shipped one except the elapsed_seconds timing field.
python3 -c "import json,sys; a,b=[json.load(open(p)) for p in sys.argv[1:]]; a.pop('elapsed_seconds'); b.pop('elapsed_seconds'); sys.exit(a!=b)" \
  regen/coverage_scenario0.json data/v2/exp005_study_analysis/analysis_coverage_posthoc/coverage_scenario0.json

# 7. Tool census eligibility (EXP-2026-002).
uv run --isolated --no-project --python 3.13 python experiments/EXP-2026-002/analysis/make_eligibility.py \
  --out-md regen/eligibility.md --out-json regen/eligibility.json
```

### Steps that need the third-party source trees

The package does not redistribute third-party source code. `ast_local_baseline.py` and
`make_case_analysis.py` read the 89 analysed repositories at their frozen commits. Fetch them (network
access required), then let `prepare_sources.py` check every file against the SHA-256 recorded in the
frozen `checkout.json`, link the trees into the annotation run directories and write
`data/v2/exp005_study_analysis_local/`, a copy of the analysis directory whose absolute run paths point
into the package. Use a freshly unpacked package for this step. The fetch loop was not part of our offline
verification; a repository deleted or rewritten on GitHub since the study cannot be fetched this way.

```sh
# Fetch (network). TREES must be outside the package.
TREES=../tosem_trees
mkdir -p $TREES
python3 prepare_sources.py --list | while IFS="$(printf '\t')" read -r id url sha; do
  git init -q "$TREES/$id" && git -C "$TREES/$id" fetch -q --depth 1 "$url" "$sha" \
    && git -C "$TREES/$id" -c advice.detachedHead=false checkout -q FETCH_HEAD
done
```

```sh
mkdir -p regen
python3 prepare_sources.py $TREES   # exit status 1 if any file differs from checkout.json
python3 paper/tosem/scripts/ast_local_baseline.py --analysis-dir data/v2/exp005_study_analysis_local \
  --out-json regen/ast_baseline_results.json
# make_case_analysis.py cross-checks against audit.tex, which make_results_floats.py writes.
uv run --isolated --no-project --python 3.13 --with matplotlib==3.11.2 \
  python paper/tosem/scripts/make_results_floats.py
python3 paper/tosem/scripts/make_case_analysis.py data/v2/exp005_study_analysis_local
uv run --isolated --no-project --python 3.13 --with matplotlib==3.11.2 --with numpy \
  python paper/tosem/scripts/make_revision_floats.py
shasum -a 256 -c SHA256SUMS --quiet   # reports only architecture-review/failure-analysis.{json,md}, see below
for t in misses audit_causes; do cmp paper/tosem/tables/$t.tex paper_floats/tables/$t.tex; done
```

`ast_local_baseline.py` prints a parity check against the shipped recall numbers. Its JSON equals
`architecture-review/ast_baseline_results.json` except the `runtime` timing fields; the
`runtime.py_parse_failures` count also depends on the Python grammar (72 under Python 3.14, 71 under 3.13).
`make_case_analysis.py` rewrites `architecture-review/failure-analysis.{json,md}` and `facts-for-prose.md`
in place and writes intermediate versions of `misses.tex` and `audit_causes.tex`, which
`make_revision_floats.py` then replaces with the paper's versions. The rewritten `facts-for-prose.md` equals
the shipped file; the two `failure-analysis` files differ from the shipped ones only in the name of the
analysis directory they record (`data/v2/exp005_study_analysis_local` instead of
`data/v2/exp005_study_analysis`).

### Steps that cannot be rerun from this package

- `paper/tosem/scripts/compute_revision_stats.py` (writes `architecture-review/tosem_revision_facts.{json,md}`,
  which the float scripts read). It needs the generator source trees under `data/v2/exp005_local/study-1`,
  the screening source manifests at the absolute paths recorded in `study.repositories.json`, and the HTTP
  response headers of the frame export, which are withheld because they carry a session cookie.
- Annotation, validator and generator runs. They need the frozen source trees, the LLM command-line tools
  and accounts named in the paper, and the generator container images; the recipes, prompts, harness and
  every transcript and output are included so that each run can be inspected.
- `experiments/EXP-2026-004/analysis/final_results.py` reads the raw pilot runs, which are not included;
  its summary tables (`*.tsv`, `tables.md`) are.
- The bundle assembly (`data/v2/exp005_study_analysis/inputs/`, `release/`) was performed by a script that
  is not part of the repository; `inputs_inventory.md` and `assemble.log` record its inputs and outputs,
  and step 3 rebuilds the bundle from them.

## Pseudonymisation

The two researchers of the human check appear as `annotator_1` and `annotator_2` in file names, fields and
free text under `experiments/EXP-2026-005/human_check/`. No mapping to their identities is included. These
files therefore differ in bytes, and in name, from the locked originals in our repository; this
substitution is the only difference. The scripts recompute every human-check result from the
pseudonymised files (step 5).

## Withheld material

- Third-party source trees (`source/`, archives and checkouts inside run directories, generator `src/`,
  `build/`, `env/` and `target/` directories); identifiers and commit SHAs are included.
- The transcripts of one negative-audit attempt
  (`runs/greyside__django-testmigrate/discovery/A/e0ebb7ed300444e3b53bb0c46d2f153a/`), which quote a
  secret key committed in that repository. The attempt's other records are included.
- The validator session transcripts (`data/v2/exp005_study/vh/transcripts/`), which contain local
  configuration of the researchers' machines; the validator's forms, assignments and roles are included.
- The HTTP response headers of the frame export (`headers.txt`).
- Run-resume bookkeeping, caches, lock files of running processes and build debris.

## License

Code (Python and shell scripts, recipes and harness) is released under the MIT License, and data and
documentation under the Creative Commons Attribution 4.0 International License (CC BY 4.0); see
`LICENSE`. Third-party material keeps its own terms:

- the sampling-frame export from SEART GitHub Search (SEART-GHS) and the repository metadata it carries;
- repository names, commit SHAs and excerpts of third-party source code quoted in transcripts, human-check
  forms, audit lists and the failure analysis, which remain under their repositories' licenses;
- raw outputs of the third-party generators and SBOM tools, which describe third-party repositories;
- the public drand randomness beacon round in `data/v2/exp005_study/drand.json`.

## How to cite

Cite the article and this package:

```
Guangsheng Yu, Tingting Bi, and Qin Wang. Replication package for "What Do AI Bills of Materials Miss?
Model and Dataset Identities in Python Source Code and the Generators That Read It". Version 1.0.0.
https://github.com/OniReimu/ai-supply-chain/tree/tosem
```
