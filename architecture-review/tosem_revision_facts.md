# TOSEM Revision Facts & Supplementary Statistics

Generated deterministically by `paper/tosem/scripts/compute_revision_stats.py` from locked local study artifacts. Machine-readable counterpart: `architecture-review/tosem_revision_facts.json`.

## 1. Subject Characteristics (89 Analysed) & Attrition Analysis (8 Missing vs. 89 Analysed)

- **Cohort**: 97 screen-positive repositories = **89 analysed** + **8 missing** (6 annotation-stage failures, 1 APFS case-collision materialisation failure, 1 checkout failure).
- **89 analysed categorical profile**: Star bands = `{'[10,100)': 64, '[100,inf)': 25}`; Archived = `0/89`; Primary library strata = `{'other': 21, 'sentence-transformers/peft': 15, 'transformers': 22, 'datasets': 25, 'diffusers': 6}`; `lastCommit` years = `{'2017': 1, '2018': 1, '2019': 2, '2020': 4, '2021': 3, '2022': 7, '2023': 5, '2024': 11, '2025': 23, '2026': 32}`.

### 1a. Attrition Comparison: 89 Analysed vs. 8 Missing (and vs. 6 Annotation-Stage Failures)

| Metric | 89 Analysed Median (IQR) [Min, Max] | 8 Missing Median (IQR) [Min, Max] | MW-U p (89 vs 8) | Cliff's δ (8 vs 89) | 6 Annot. Fail Median (IQR) | MW-U p (89 vs 6) |
|---|---:|---:|---:|---:|---:|---:|
| `stars` | 33.0 (96.0) [10, 8,829] | 41.5 (99.0) [10, 9,056] | 0.5461 | -0.131 | 73.5 (149.5) | 0.7421 |
| `size_kb` | 3,199.0 (25,901.0) [40, 976,811] | 5,294.0 (25,810.2) [1,492, 133,758] | 0.3286 | +0.211 | 5,294.0 (2,197.0) | 0.5558 |
| `commits` | 38.0 (135.0) [1, 5,793] | 63.5 (377.2) [4, 1,533] | 0.4275 | +0.171 | 26.0 (254.0) | 0.9817 |
| `contributors` | 2.0 (2.0) [0, 158] | 2.0 (1.2) [1, 17] | 0.4526 | +0.156 | 2.5 (1.8) | 0.5032 |
| `seart_code_lines` | 6,735.0 (15,122.0) [234, 583,819] | 40,899.5 (66,839.8) [8,387, 332,026] | 0.0025 | +0.649 | 38,046.5 (34,479.8) | 0.0147 |
| `seart_py_code_lines` | 4,996.0 (11,416.0) [141, 201,267] | 15,928.0 (25,549.0) [7,859, 78,681] | 0.0060 | +0.590 | 15,759.0 (17,100.0) | 0.0213 |
| `tracked_files` | 39.0 (73.0) [1, 2,146] | 109.0 (128.5) [29, 474] | 0.0331 | +0.458 | 71.0 (92.5) | 0.1525 |
| `tracked_py_files` | 39.0 (73.0) [1, 2,145] | 97.0 (124.8) [29, 474] | 0.0342 | +0.455 | 70.0 (88.2) | 0.1525 |
| `tracked_bytes` | 3,170,209.0 (12,132,471.0) [23,582, 240,827,562] | 11,154,990.0 (10,398,372.2) [486,593, 24,681,453] | 0.1586 | +0.303 | 9,357,783.0 (9,998,619.2) | 0.3089 |
| `checkout_py_nonempty_loc` | 6,136.0 (11,477.0) [168, 224,875] | 22,161.0 (31,830.8) [8,482, 109,411] | 0.0070 | +0.579 | 21,386.0 (22,675.8) | 0.0250 |

### 1b. Per-Repository Detail for the 8 Missing Repositories

| Repository | Loss Kind | Stars | SEART Total LOC | SEART Py LOC | Checkout Py LOC | Tracked Files | Tracked MB |
|---|---|---:|---:|---:|---:|---:|---:|
| `bdambrosio__Cognitive_workbench` | apfs_materialisation_failure | 10 | 200,634 | 78,681 | 109,411 | 474 | 17.32 |
| `AMD-AGI__Instella-MoE` | annotation_failure | 77 | 332,026 | 58,669 | 68,857 | 256 | 14.24 |
| `vox-serve__vox-serve` | annotation_failure | 70 | 30,689 | 26,876 | 34,065 | 54 | 4.84 |
| `mingruWang__Yolov8-IST` | annotation_failure | 10 | 45,404 | 21,867 | 31,783 | 154 | 3.92 |
| `mila-ai4h__ai4h_aims-au` | checkout_failure | 13 | 36,395 | 9,989 | 12,539 | 130 | 8.44 |
| `OrangeSodahub__SceneCraft` | annotation_failure | 208 | 17,794 | 9,651 | 10,989 | 29 | 13.87 |
| `hggzjx__RewardAuditor` | annotation_failure | 11 | 58,862 | 8,148 | 10,762 | 42 | 24.68 |
| `bigscience-workshop__petals` | annotation_failure | 9,056 | 8,387 | 7,859 | 8,482 | 88 | 0.49 |

### 1c. SE Project Archetype Stratification (89 Analysed Repositories)

| Archetype | Repos (% of 89) | Elig. Repos | Elig. Sites | Det. Sites | Undet. Sites (%) | Ext. Input (%) | Legacy Alias (%) | Macro Repo Undet. (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Research / Training / Paper Code | 44 (49.4%) | 36 | 488 | 68 | 420 (86.1%) | 356 (73.0%) | 57 (11.7%) | 78.0% |
| Library / SDK / Framework / Runtime | 21 (23.6%) | 16 | 230 | 77 | 153 (66.5%) | 96 (41.7%) | 48 (20.9%) | 80.0% |
| End-User App / UI / Plugin / Service | 10 (11.2%) | 10 | 25 | 13 | 12 (48.0%) | 7 (28.0%) | 3 (12.0%) | 42.1% |
| Benchmark / Dataset / Tutorial / Collection | 14 (15.7%) | 13 | 140 | 15 | 125 (89.3%) | 68 (48.6%) | 47 (33.6%) | 76.6% |

## 2. Verifiable Provenance Details (Plugging Manuscript Gaps)

- **SEART-GHS export**: URL `https://seart-ghs.si.usi.ch/api/r/download/csv?language=Python&starsMin=10`, downloaded `2026-10-16T03:56:20Z`–`2026-10-16T04:16:57Z` (HTTP `Date: Fri, 16 Oct 2026 03:56:23 GMT`, `attachment;filename=results.csv.gz`), `87,936,508` bytes, SHA-256 `2ab044e00b151bade494bf8efc197fd17c1e969fa0e3fe50dc365479c3895a32`; `434,007` records (`11,881` forks + `13` dev/V exclusions -> `422,113` frame repositories).
- **drand randomness beacon**: Round `6564236` (`https://api.drand.sh/public/6564236`, chain `8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce`), registered `2026-10-18T21:14:31Z`, scheduled `2026-10-18T21:15:00+00:00`, fetched `2026-10-18T21:15:22.632700+00:00`; randomness `26c7e4c9ac233ecfe7d5f1a4d723264884771f99bb3e4c1bfaf3dad1dff3a168`; derived seed `1137bfdd8eace8e08ee44bc2570ad49aa6458680dc2a0f777074f603318faad0`.
- **Adapter validation models (Appendix C)**: Independent re-implementation from spec alone = **Codex (gpt-6.1-sol, reasoning effort high)**; 20% seeded raw-output check (30/150 cells) = **Claude Opus 5.5 (main session; Co-Authored-By on freeze commit b5d49a141d5b7f1957920c291eb6ce1560331dd8)** (frozen commit `b5d49a141d5b7f1957920c291eb6ce1560331dd8`; 150/150 identical G (278 triples before airom concludedValue fix; 280 triples after fix)).
- **Two failed AIBOM generator runs (Appendix D)**:
  - `T07` (cdxgen, T-AI mode (cdxgen_t-ai.json)) on `ShineChen1024__oms-Diffusion` (`5bc482d20fba`): `outcome=fetch-target_failed`, phase `fetch-target` exit `5` (1.8 s, `oom_kill=0`), error: `git fetch: error: failed to read delta-pack base object 0e6c2e22b192f486645b1d3e8d9224bc1400ce2b | fatal: unpack-objects failed`. 13 other recipes completed on the exact same commit.
  - `T08` (deltacodec-aibom-cli, default (deltacodec-aibom-cli_default.json)) on `hscspring__multi-label-text-classification-for-chinese` (`f0ae98bfffea`): `outcome=fetch-target_failed`, phase `fetch-target` exit `5` (2.0 s, `oom_kill=0`), error: `git fetch: fatal: bad tree object 69beb5d47d60ee78b2e9a0a1f1cb33216b97e83c | error: remote did not send all necessary objects`. 13 other recipes completed on the exact same commit.
- **Control failures**: `T06` (`cdxgen_default`) hit OOM (`4096 MB`) on `mage-ai__mage-ai`; `T11` (`pip-audit_default`) failed 89/89 due to offline execution (`--network none`).

## 3. Dual-Definition Sensitivity (RQ1) & Human-Check Sensitivity (RQ2)

### 3a. RQ1 Eligible Site Breakdown (n = 883) & Dual-Definition Undetermined Share

- `determined`: **173** (19.59%)
- `legacy_alias`: **155** (17.55%)
- `external_input`: **527** (59.68%)
- `codebook_ambiguity`: **17** (1.93%)
- `other`: **11** (1.25%)
- **Legacy aliases (155)**: `149/155` (96.1%) are pure source literals/constants (`literal`: 121, `constant`: 26, `constant+literal`: 2); the remaining `6` are finite source-fixed alias sets routed via repo lookup/config/bounded CLI. Types: `{'model': 99, 'unknown': 7, 'dataset': 49}`.
- **External input (527)**: `72/527` (13.7%) carry a `literal` or `constant` route alongside the external channel (replaceable static default/fallback in source); `65/527` had an identity noted by at least one annotator prior to adjudication.
- **Dual-definition sensitivity**: Strict canonical = **80.41%** (710/883); treating all 155 legacy aliases as determined = **62.85%** (555/883, -17.55 pp); treating only the 149 pure literal/constant legacy aliases as determined = **63.53%** (561/883); even treating both all 155 legacy aliases AND all 72 static-default external sites as determined leaves **54.70%** (483/883) undetermined.

### 3b. RQ2 Sensitivity to Human-Check Reference Errors

- **Human-check sample corrections**: 6 undetermined sites moved to determined (5 `DISPUTED`, 1 `UND`; all 6 are models, 0 datasets), yielding **5 new unique `(repo, model)` relations** across 3 repos (`Xmaster6y/tdhook` +1, `LiewFeng/TeaCache` +3, `CzzzzH/FreeArt3D` +1 creating a 30th model-bearing repo). 4 of the 5 new relations (`mwhanna/gemma-scope-transcoders`, `OpenSora-VAE-v1.2`, `CogVideoX-2b`, `Latte-1`) were missed by **all 9** AIBOM configurations; 1 (`JeffreyXiang/TRELLIS-image-large` in `FreeArt3D`) was found by 7 configurations.
- **Population extrapolation (`sensitivity.py`)**: +36.89 determined sites (173 -> 209.9; undetermined share 80.41% -> 76.14%). Tool ranking unchanged under sample-verified correction: **True**; unchanged under uniform worst/best-case extrapolation: **True**.

| Configuration | Base Model Macro (29 repos) | Sample-Corr. Macro (30 repos) | Δ Macro | Base Micro (63 rels) | Extrap. Micro (+37 miss / hit) | Extrap. Macro (+6 repos miss / hit) | Confirmed Outside Ref (at Undet. Site) |
|---|---:|---:|---:|---:|---:|---:|---:|
| aibomgen-cli, default | 0.556 | 0.553 | -0.003 | 0.524 | 0.330 / 0.700 | 0.461 / 0.632 | 22 (18) |
| airom, pinned rules | 0.321 | 0.336 | +0.015 | 0.349 | 0.220 / 0.590 | 0.266 / 0.437 | 2 (2) |
| cdxgen, AIBOM mode | 0.448 | 0.457 | +0.009 | 0.429 | 0.270 / 0.640 | 0.371 / 0.542 | 13 (12) |
| cdxgen, T-AI mode | 0.419 | 0.429 | +0.010 | 0.349 | 0.220 / 0.590 | 0.347 / 0.518 | 13 (12) |
| deltacodec-aibom-cli, default | 0.350 | 0.359 | +0.010 | 0.381 | 0.240 / 0.610 | 0.290 / 0.461 | 2 (2) |
| hts-aibom, default | 0.000 | 0.000 | +0.000 | 0.000 | 0.000 / 0.370 | 0.000 / 0.171 | 0 (0) |
| operational-aibom, default | 0.000 | 0.000 | +0.000 | 0.000 | 0.000 / 0.370 | 0.000 / 0.171 | 0 (0) |
| trusera-ai-bom, default | 0.292 | 0.306 | +0.013 | 0.333 | 0.210 / 0.580 | 0.242 / 0.414 | 2 (2) |
| trusera-ai-bom, --deep | 0.292 | 0.306 | +0.013 | 0.333 | 0.210 / 0.580 | 0.242 / 0.414 | 2 (2) |

## 4. RQ3 Output Audit: Out-of-Scope AI Component vs. True Noise & Model/Dataset Split

- **14 paper configurations total (`12,337` records)**: Confirmed = `270`, Unsubstantiated = `215`, Legacy alias = `68`, Invalid = `11784` (**Out-of-scope AI component = `1540` [13.1% of invalid]**, **True noise = `10244` [86.9% of invalid]**).
- **13 paper configurations excluding `aibomgen-cli` (`3,865` records)**: Invalid = `3469` (**Out-of-scope AI component = `1476` [42.5% of invalid]**, **True noise = `1993` [57.5% of invalid]**).

| Tool | Configuration | Total | Conf. | Unsub. | Alias | Invalid | Out-of-Scope AI (% inv) | True Noise (% inv) | Model (Tot/Conf/Inv) | Dataset (Tot/Conf/Inv) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| T01 | aibomgen-cli, default | 8,472 | 55 | 93 | 9 | 8,315 | 64 (0.8%) | 8,251 (99.2%) | 8,450/55/8,293 | 22/0/22 |
| T02 | airom, pinned rules | 323 | 44 | 0 | 9 | 270 | 87 (32.2%) | 183 (67.8%) | 123/24/98 | 200/20/172 |
| T05 | cdxgen, AIBOM mode | 760 | 41 | 48 | 8 | 663 | 98 (14.8%) | 565 (85.2%) | 756/40/660 | 4/1/3 |
| T07 | cdxgen, T-AI mode | 750 | 36 | 48 | 8 | 658 | 98 (14.9%) | 560 (85.1%) | 746/35/655 | 4/1/3 |
| T08 | deltacodec-aibom-cli, default | 393 | 48 | 10 | 18 | 317 | 29 (9.1%) | 288 (90.9%) | 149/26/107 | 244/22/210 |
| T09 | hts-aibom, default | 354 | 0 | 0 | 0 | 354 | 32 (9.0%) | 322 (91.0%) | 76/0/76 | 278/0/278 |
| T10 | operational-aibom, default | 207 | 0 | 0 | 0 | 207 | 189 (91.3%) | 18 (8.7%) | 197/0/197 | 10/0/10 |
| T15 | trusera-ai-bom, default | 312 | 23 | 8 | 8 | 273 | 263 (96.3%) | 10 (3.7%) | 312/23/273 | 0/0/0 |
| T14 | trusera-ai-bom, --deep | 723 | 23 | 8 | 8 | 684 | 665 (97.2%) | 19 (2.8%) | 723/23/684 | 0/0/0 |
| T03 | aisbom (control) | 43 | 0 | 0 | 0 | 43 | 15 (34.9%) | 28 (65.1%) | 43/0/43 | 0/0/0 |
| T06 | cdxgen, default SBOM (control) | 0 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 (0.0%) | 0/0/0 | 0/0/0 |
| T11 | pip-audit (control) | 0 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 (0.0%) | 0/0/0 | 0/0/0 |
| T12 | syft (control) | 0 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 (0.0%) | 0/0/0 | 0/0/0 |
| T13 | trivy (control) | 0 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 (0.0%) | 0/0/0 | 0/0/0 |
| T04 | akumar-aibom, source run (supplementary) | 54 | 6 | 1 | 1 | 46 | 5 (10.9%) | 41 (89.1%) | 54/6/46 | 0/0/0 |

## 5. Generator Selection Funnel & Ecosystem Metadata (EXP-2026-002)

- **Census date**: `2026-10-02T08:02:47Z` (rev 2: `2026-10-02T08:18:05Z`); `25` census entries across `23` unique repositories -> **7 AIBOM tools (9 configurations)** + **5 controls** + 1 supplementary (`akumar0205/AIBOM`) + 1 diagnostic (`Cisco aibom`).

| Tool | Stars (Census) | Licence | Pin | Role | C1/C2/C3/C4 |
|---|---:|---|---|---|---|
| cdxgen (AI/ML BOM mode: `aibom` / `-t ai`) | 1,082 | Apache-2.0 | v13.2.0 @ 3cf97ae6c10b | counted | MET / MET / MET / MET |
| Cisco AI Defense `aibom` (cisco-aibom) | 113 | Apache-2.0 | 1.10.0 @ 5e4bd8faeaec | diagnostic | MET / MET for inst / MET / MET |
| Trusera `ai-bom` | 340 | Apache-2.0 | v3.6.0 (tag, no GitHub release) @ 00992649c9ef | counted | MET / MET / MET / MET |
| AIBoMGen CLI (aibomgen-cli) | 9 | AGPL-3.0 | v0.2.1 @ 9093c3b90bf6 | counted | MET / MET / MET / MET |
| safedep `xbom` | 38 | Apache-2.0 | v0.0.3 @ 4d76ed06a777 | excluded: criterion 4 | MET / MET / MET / NOT MET |
| airom | 16 | Apache-2.0 | v0.4.7 @ 8b2e2fd299a3 | counted | MET / MET / MET / MET |
| Drako Agent-BOM (`drako bom`) | 8 | NOASSERTION (GitHub); pyproject L10 `license = "BUSL-1.1"` | v3.0.0 @ a702ced2daac | excluded: criterion 1 | NOT MET / MET / MET / UNCLEAR |
| DeltaCodec AIBOM-CLI (`ai-bom`) | 0 | MIT | no release; HEAD @ e5eebb4911b4 | counted | MET / MET at a pin / MET / MET |
| Hts-Public-Fork `aibom` (AiBOM) | 1 | Apache-2.0 | no release; HEAD @ b41a770b40a1 (pyproject 0.2.0) | counted | MET / MET at a pin / MET / MET |
| Syft (AI cataloguers: gguf-cataloger, safetensors-cataloger) | 9,632 | Apache-2.0 | v1.54.0 @ cc326e45a621 | control | MET / MET / MET by the l / MET |
| Snyk `snyk aibom` | — | UNVERIFIED (commercial product; licence of the CLI not read) | — | excluded: commercial | NOT MET / UNCLEAR / MET / MET |
| ALOHA | 7 | NOASSERTION (GitHub) | no release; HEAD @ 19734725db03 | excluded: other_contract | MET / MET / NOT MET / MET |
| OWASP AIBOM Generator | 101 | NOASSERTION (GitHub); pyproject `license = { text = "Apache-2.0" }` | no release; HEAD @ 9b8056a66c03 (pyproject 1.0.2) | excluded: other_contract | MET / MET / NOT MET / MET |
| Lab700xOrg `aisbom` (aisbom-cli) | 80 | Apache-2.0 | v1.6.0 @ 5ba631977b56 | control | MET / MET / MET by the l / MET |
| Google `k8s-aibom` | 52 | Apache-2.0 | v1.5.1 @ 7193c15191a3 | excluded: other_contract | MET / NOT MET for  / NOT MET / MET |
| `roar` (treqs) | 5 | Apache-2.0 | v0.4.7 @ af8160de1d84 | excluded: runtime_track | MET / UNCLEAR / NOT MET / UNCLEAR |
| AIGen | 0 | Apache-2.0 | no release; HEAD @ c18d276abab9 | excluded: other_contract | MET / UNCLEAR / NOT MET / MET |
| AIBoMGen platform (v1) | 3 | AGPL-3.0 | v1.0 @ b4f176d2e6a3 (read at HEAD dcf8a23aba44) | excluded: other_contract | MET / NOT MET / NOT MET / UNCLEAR |
| syft (default) | — | Apache-2.0 | v1.54.0 @ cc326e45a621 | control |  /  /  /  |
| trivy | — | Apache-2.0 | v0.75.0 @ 591e9799316a | control |  /  /  /  |
| cdxgen (default, no AI mode) | — | Apache-2.0 | v13.2.0 @ 3cf97ae6c10b | control |  /  /  /  |
| pip-audit | — | Apache-2.0 | v2.10.1 @ 8894eb8cee03 | control |  /  /  /  |
| akumar0205/AIBOM | 3 | MIT | no release, no tag; HEAD @ 71764ba2334e | excluded: criterion 2 | MET / MET at a pin / MET / MET for the  |
| kriskimmerle/aibom | 1 | MIT | no release, no tag; HEAD @ 92f9c04c60c8 | control | MET / MET at a pin / MET by the l / UNCLEAR |
| Jason-Doyle/operational-aibom | 2 | Apache-2.0 | v1.0.0 @ eea2513180df | counted | MET / MET at the r / MET / MET |

## 6. 120-Repository Execution Pilot Provenance (EXP-2026-004)

- **Pool**: `54,836` repositories across 12 cells = 4 library families (diffusers, sentence-transformers/peft, datasets, transformers) x 3 star bands ([0,10), [10,100), [100,inf)).
- **Estimation prefix**: `120` repositories (10 repositories per cell across 12 cells, uniformly permuted with drand public randomness).
- **Screening funnel**: S1 retrievable = `120/120` (100.00%); S2 complete runnable command = `51/120` (41.16%, 69 static losses); S3 no documented blocker = `30/120` (22.92%, 21 static losses); + 1 Python-3.6 interpreter-scope loss.
- **Execution funnel (CETUS CPU-only sandbox)**: L0 E1/E2 = `10-12/120` (8.76%-11.69%), L0 E3 Hub-resolved load = **`1-3/120 (1 confirmed: ritabratamaiti/AnyModal; 2 unresolved: a015 capture defect, a030 unestablished env translation)`** (`0.04%-2.97%`, CI `[0.00%, 8.11%]`); L1 E1/E2 = `2/120`, L1 E3 = `0/120`.
- **Closed execution dispositions**: {'static_exclusions': 90, 'interpreter_scope_loss_py36': 1, 'execution_losses': 24, 'build_tmp_store_censor': 1, 'completed_zero_hub_loads_E2': 1, 'confirmed_E3': 1, 'unresolved': 2}. Causes: Missing native system libraries (libGL, libxcb), missing C/CUDA compilers (llama-cpp-python, flash-attn, pytrec_eval), unresolvable/conflicting version pins (timm, torch, autoawq, sklearn stub), unavailable GPU/Triton/Docker, and missing local inputs/datasets or script-path mismatches.
- **External curated benchmarks (Source B)**: SUPER = 45 repos -> 28 S2 -> 21 S3 -> 0 confirmed E3 (bounds 0-4 L0, 0-3 L1); ML-Bench = 18 repos -> 8 S2 -> 5 S3 -> 0 confirmed E3 (bounds 0 L0, 0-1 L1).
