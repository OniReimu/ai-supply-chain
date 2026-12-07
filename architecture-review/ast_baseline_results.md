# Lightweight Deterministic AST Baseline Results (Stage 2)

- **Script:** `paper/tosem/scripts/ast_local_baseline.py` (Python standard library only, no LLMs, no network, no code execution)
- **Machine-readable output:** `architecture-review/ast_baseline_results.json`
- **Data source:** Frozen EXP-2026-005 study checkouts and locked analysis bundle (`data/v2/exp005_study_analysis`, read-only)
- **Parity check:** `PASS` — reproduces `T01/model` (`aibomgen-cli`) and `T05/dataset` (`deltacodec`) macro recall and 2,000-replicate whole-repository bootstrap 95% CIs (`derived_seed(study_seed, "main")`) to `< 1e-12`.
- **No-leakage / zero-tuning discipline:** Implemented strictly from first principles and the five engineering recommendations in §5 Discussion without inspecting study repository contents or reference identities beforehand, and without tuning on the 89 study repositories after running.

---

## 1. Baseline Design

The analyzer scans tracked `.py` files and `.ipynb` code cells within the study source boundary (excluding `.git`, `.codex`, `.agents`, `.agent`, `.gemini`, `.claude`, and agent instruction files; skipping Markdown, comments, and documentation) via Python's `ast` module:

1. **Fixed loading signature list:**
   - **Four core Hugging Face entry points** (matching the study screener's `SINKS`): `from_pretrained` (model), `load_dataset` (dataset; skips locally defined `def load_dataset` when `datasets` is not imported), `hf_hub_download` (model/dataset via `repo_type`), and `snapshot_download` (model/dataset via `repo_type`).
   - **Standard HF Hub library entry points from the study screening catalogue (`extract_candidates.py`):** `transformers.pipeline` / `optimum.pipeline` (reads `model=` or arg 1, never task arg 0), `sentence_transformers.SentenceTransformer` / `CrossEncoder`, `speechbrain.from_hparams` (`source=`), `huggingface_hub.from_pretrained_keras` / `from_pretrained_fastai` / `hf_hub_url`, `huggingface_sb3.load_from_hub`, `pythae.load_from_hf_hub`, `smolagents.InferenceClientModel` / `TransformersModel`, `timm.create_model` / `open_clip.{create_model_and_transforms,get_tokenizer}` (requiring `hf-hub:` / `hf_hub:` prefix), and receiver-qualified `bertopic.load` / `spacy.load` / `flair.load`.
2. **Deterministic intra-file value resolution:**
   - Resolves direct string literals, sequential local variable assignments (with `if/elif/else`, `try/except`, `for`-loop, and comprehension tracking), module-level constants, class attributes and non-parameter `__init__` attributes, static `dict` / `list` / `tuple` / `SimpleNamespace` structures, finite-domain dictionary subscript/lookup projection (capped at 20 values), and constant string operations (`+`, f-strings, `.format`, `%`, `os.path.join`, `"/".join`).
   - **Strict exclusion of replaceable inputs:** `argparse` (`add_argument` / `parse_args`), `os.environ` / `os.getenv`, `sys.argv`, UI inputs, and function/dataclass parameters are typed as `Replaceable` rather than `Fixed`, so they do not pollute strict determined output. Any canonical defaults they carry are tracked separately (testing §5 Recommendation 5).
3. **Relation typing (`repo_type`):**
   - `load_dataset` emits `dataset`; `from_pretrained` and model-loader catalogue calls emit `model`; `hf_hub_download`, `snapshot_download`, and `hf_hub_url` inspect `repo_type` (`"dataset"` -> `dataset`, `"model"` or omitted/`None` -> `model`, `"space"` -> skipped, dynamic unknown -> undetermined).
4. **Canonical Hub validation and local-path filtering:**
   - Strips official HF prefixes (`hf://`, `https://huggingface.co/`, `datasets/`, `models/`, `/tree|blob|resolve/...`) matching `adapt.py`, enforces canonical `namespace/name` (`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`), rejects non-HF URLs, file extensions (`.pt`, `.json`, `.py`, etc.), templates, and paths that exist on disk inside the repository tree (mirroring `transformers`' local-directory precedence). Bare names (no `/`) are rejected from strict output and logged separately (`75` unique bare names across `177` sites).

---

## 2. Headline Recall & Output Validity vs. the 9 Existing Configurations

| Configuration | Runs | Model Recall [95% CI] | Model Bounds | Dataset Recall [95% CI] | Dataset Bounds | Emitted | Confirmed | Unsub. | Invalid | Legacy Alias |
|---|---:|---|---|---|---|---:|---:|---:|---:|---:|
| **`ast_local_baseline` (strict)** | **89** | **0.82 [0.68, 0.93]** | **[0.38, 0.91]** | **0.88 [0.67, 1.00]** | **[0.23, 0.97]** | **93** | **77 (82.8%)** | **12 (12.9%)** | **4 (4.3%)** | **0** |
| `aibomgen-cli`, default | 89 | 0.56 [0.38, 0.72] | [0.26, 0.79] | 0.00 [0.00, 0.46] | [0.00, 0.73] | 8,472 | 55 (0.6%) | 93 (1.1%) | 8,315 (98.1%) | 9 |
| `airom`, pinned rules | 89 | 0.32 [0.16, 0.49] | [0.15, 0.68] | 0.56 [0.25, 0.83] | [0.15, 0.88] | 323 | 44 (13.6%) | 0 (0.0%) | 270 (83.6%) | 9 |
| `cdxgen`, AIBOM mode | 89 | 0.45 [0.27, 0.62] | [0.21, 0.74] | 0.04 [0.00, 0.14] | [0.01, 0.74] | 760 | 41 (5.4%) | 48 (6.3%) | 663 (87.2%) | 8 |
| `cdxgen`, T-AI mode | 88 | 0.42 [0.25, 0.59] | [0.20, 0.74] | 0.04 [0.00, 0.14] | [0.01, 0.74] | 750 | 36 (4.8%) | 48 (6.4%) | 658 (87.7%) | 8 |
| `deltacodec-aibom-cli`, default | 88 | 0.35 [0.19, 0.52] | [0.16, 0.70] | 0.61 [0.33, 0.86] | [0.16, 0.90] | 393 | 48 (12.2%) | 10 (2.5%) | 317 (80.7%) | 18 |
| `hts-aibom`, default | 89 | 0.00 [0.00, 0.23] | [0.00, 0.53] | 0.00 [0.00, 0.46] | [0.00, 0.73] | 354 | 0 (0.0%) | 0 (0.0%) | 354 (100.0%) | 0 |
| `operational-aibom`, default | 89 | 0.00 [0.00, 0.23] | [0.00, 0.53] | 0.00 [0.00, 0.46] | [0.00, 0.73] | 207 | 0 (0.0%) | 0 (0.0%) | 207 (100.0%) | 0 |
| `trusera-ai-bom`, default | 89 | 0.29 [0.14, 0.46] | [0.14, 0.67] | 0.00 [0.00, 0.46] | [0.00, 0.73] | 312 | 23 (7.4%) | 8 (2.6%) | 273 (87.5%) | 8 |
| `trusera-ai-bom`, `--deep` | 89 | 0.29 [0.14, 0.46] | [0.14, 0.67] | 0.00 [0.00, 0.46] | [0.00, 0.73] | 723 | 23 (3.2%) | 8 (1.1%) | 684 (94.6%) | 8 |
| *Union of all 9 existing configs* | — | *0.59* | — | *0.68* | — | — | — | — | — | — |

Exact unrounded estimates for `ast_local_baseline` (strict):
- **Model recall:** `0.8165` (`23.6786 / 29` repos; `47 / 63` relations), 95% CI `[0.6847, 0.9290]`, non-response bounds `[0.3819, 0.9142]`.
- **Dataset recall:** `0.8750` (`10.5000 / 12` repos; `29 / 32` relations), 95% CI `[0.6667, 1.0000]`, non-response bounds `[0.2333, 0.9667]`.

---

## 3. Table 5 Breakdown (Determined Reference Relations, $n = 95$)

| Relations grouped by | Relations | Found by AST baseline (strict) | Found by any of 9 existing configs | Newly recovered (missed by all 9) | Union (baseline + 9) |
|---|---:|---:|---:|---:|---:|
| *Where the identity string is written* | | | | | |
| At the loading site | 58 | **58** (100%) | 53 (91%) | +5 | 58 |
| Elsewhere in a Python file | 32 | **18** (56%) | 4 (13%) | +16 | 20 |
| Only in a notebook | 1 | **0** (0%) | 1 (100%) | 0 | 1 |
| In no file of the source tree | 4 | **0** (0%) | 0 (0%) | 0 | 0 |
| *Loading function* | | | | | |
| `from_pretrained` | 48 | **35** | 25 | +11 | 36 |
| `load_dataset` | 23 | **23** | 23 | 0 | 23 |
| `snapshot_download` | 10 | **6** | 4 | +4 | 8 |
| `hf_hub_download` | 8 | **7** | 4 | +3 | 7 |
| Other (`from_hparams`, `SentenceTransformer`, `pipeline`, combined) | 6 | **5** | 2 | +3 | 5 |
| *Relation type* | | | | | |
| Model | 63 | **47** | 34 | +15 | 49 |
| Dataset | 32 | **29** | 24 | +6 | 30 |
| **All relations** | **95** | **76 (80.0%)** | **58 (61.1%)** | **+21** | **79 (83.2%)** |

Key takeaways:
- The baseline recovers **100% (58/58)** of identities written at the loading site (including all 5 missed by every existing tool: `from_hparams` in `declare-lab/HyperTTS` and `slp-rl/sc-phase`, and `repo_type="dataset"` calls in `moona3k/mlx-qwen3-asr` and `picovoice/speech-to-text-benchmark`).
- On `Elsewhere in a Python file`, simple intra-file variable/constant/dict propagation jumps recovery from **4/32** (all 9 existing tools combined) to **18/32**, recovering **16** identities missed by all 9 tools (including `black-forest-labs/FLUX.1-dev` at site S2 of the paper's motivating example `jax-explorer/ComfyUI-DreamO`, `dianetc/OBLIQ-Bench` via module constant `DATASET_REPO`, and `PeterJinGo/wiki-18-corpus` / `wiki-18-e5-index` via `hf_hub_download(..., repo_type="dataset")`).
- **3** reference relations are found by at least one existing tool (`aibomgen-cli` or `cdxgen`) and missed by strict intra-file AST: `Xmaster6y/tdhook` `google/gemma-2-2b` (loaded from a committed JSON config file in a notebook; `aibomgen-cli` matched Markdown text), `GPBench/TinyverseGP` `Qwen/Qwen2.5-Coder-1.5B` (interprocedural), and `benchopt/benchmark_tsfm` `autogluon/fev_datasets` (interprocedural).

---

## 4. Complete Output Audit of All 93 Strict Emitted Records

Every emitted record is accounted for under the exact RQ3 audit taxonomy (0 unaudited):

| Audit Decision | Count | Share | Cause / Breakdown |
|---|---:|---:|---|
| **Confirmed** | **77** | **82.8%** | **76** `confirmed:matches_locked_reference` (rule b: 47 model + 29 dataset) + **1** `confirmed:code_load` outside reference (`CzzzzH/FreeArt3D`, `JeffreyXiang/TRELLIS-image-large` via vendored `TrellisImageTo3DPipeline.from_pretrained`, already audited as `confirmed:code_load` in `audit_decisions.jsonl`). |
| **Unsubstantiated** | **12** | **12.9%** | All 12 are cause **C6 (`No loading site` / `unsubstantiated:other`)** from a single dict projection in `jeankassio/ComfyUI-AceStep_SFT` (`nodes.py:678-681`, `repo_id = _ANALYSIS_MODELS[model_key]; snapshot_download(repo_id, ...)`): `_ANALYSIS_MODELS` lists 14 real Hub models, of which 2 have selecting callers (in reference) and 12 have no selecting caller in the frozen source (verified against `reference/site_provenance.json`). **0** `Docs only` (C5). |
| **Invalid** | **4** | **4.3%** | All 4 are cause **C3 (`Non-Hub string` / `invalid:non_hub_string`)** from a single repository (`reactive-systems/ml2` tests calling `ml2.datasets.load_dataset(...)` with `"ltl-spec/jarvis-0"`, `"ltl-spec/sc-0"`, `"ltl-syn/scpa-2"`, `"test/t-1"` — project-local bucket names, already audited as `invalid:non_hub_string` in `audit_decisions.jsonl`). **0** `No identity` (C1), **0** `Bare name` (C2), **0** `Mis-recorded` (C4). |
| **Legacy alias** | **0** | **0.0%** | Filtered out by canonical `namespace/name` validation (75 unique bare names across 177 loading sites tracked separately). |
| **Total** | **93** | **100.0%** | — |

---

## 5. Structural Limits Revealed (Remaining 19 Misses & Separate Replaceable Defaults)

1. **Why 19 of 95 determined relations remain missed by intra-file AST:**
   - **14** (`Elsewhere in a Python file`): **12** require interprocedural / cross-file call-graph propagation (e.g., `ChandanKSahu/MiRAGE` 5 models, `benchopt/benchmark_tsfm` 2 datasets, `GPBench/TinyverseGP`, `LiewFeng/TeaCache`, `ShineChen1024/oms-Diffusion`, `moona3k/mlx-qwen3-asr`, `zhizdev/mvdfusion`), and **2** rely on framework pass-through (`Anikethh/IRIS-Interactive-Research-Ideation-System`, `tencentarc/masactrl`).
   - **1** (`Only in a notebook`): `Xmaster6y/tdhook` (`google/gemma-2-2b`) reads the model ID from a committed JSON configuration file (`reference["provenance"]["model"]`).
   - **4** (`In no file of the source tree`): `DeepWok/mase` constructs `facebook/wav2vec2-*` dynamically across functions.
2. **Separately tracked undetermined sites and replaceable defaults (§5 Rec. 5):**
   - The baseline flags **711** undetermined loading sites (plus **177** bare-name sites and **37** rejected local-path/non-Hub sites) alongside **141** determined loading sites.
   - Across those undetermined sites, the baseline extracts **22** canonical replaceable default identities (15 function parameter defaults, 7 CLI `--default` values). Every single one of the 22 is a real Hub model or dataset at a real loading site: **5** happen to be in the reference inventory (internal helper defaults never overridden in the repo; adding them raises model recall from `0.82` to `0.87`, 95% CI `[0.76, 0.96]`), and **17** are replaceable defaults at undetermined sites (including the paper's `Sandrro/sloyka` `DeepPavlov/rubert-base-cased` example and `THUDM/glm-edge-1.5b-chat`). Keeping them in a separate `undetermined_defaults` channel preserves strict determination semantics while giving consumers actionable visibility.
3. **Optional 1-hop intra-file wrapper check:** Added `0` extra records (all 12 remaining interprocedural misses cross file boundaries or pass through helper defaults rather than un-defaulted 1-hop same-file wrappers).

---

## 6. Runtime & Edge Cases

- **Wall-clock runtime:** **17.74 s** total across all 89 repositories (`10,366` `.py` files and `105` `.ipynb` notebooks), averaging **199.4 ms/repo** (max `2,011.1 ms` on the largest repository).
- **Parse failures:** `72 / 10,366` `.py` files (`0.69%`, e.g., legacy Python 2 syntax or template files) failed `ast.parse` and were skipped gracefully.
- **Two concrete edge cases observed in the audit:**
  1. *Shadowed non-HF `load_dataset` imports:* `reactive-systems/ml2` imports `load_dataset` from its own `ml2.datasets` package rather than Hugging Face `datasets`. Checking the imported package origin for `load_dataset` would eliminate all 4 invalid records (reaching 0 invalid records across all 89 repos), illustrating why library-origin verification matters even for signature names that look HF-specific.
  2. *Over-approximation in finite-domain dict projection:* `jeankassio/ComfyUI-AceStep_SFT` defines a 14-entry model map `_ANALYSIS_MODELS`, only 2 entries of which have live callers in the source. Pure intraprocedural dict projection trades 2 newly recovered models (missed by all 9 tools) for 12 unsubstantiated sibling entries from the same map — a clean illustration of the soundness/precision trade-off without interprocedural reachability.
