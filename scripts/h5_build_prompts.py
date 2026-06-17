"""Build per-annotator prompt files for H5 extractor precision.
LLM-A: rubric WITH few-shot anchors (frozen prompt)
LLM-B: rubric WITHOUT anchors (rubric-only)
LLM-C: rubric WITHOUT anchors, optimized for codex CLI

Each prompt embeds all 30 repos' evidence and asks for a single JSONL response.
"""
from __future__ import annotations

import json
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data" / "h5_extractor_precision"
SCRIPTS_DIR = PROJECT_DIR / "scripts"
EVIDENCE_PATH = DATA_DIR / "inputs" / "evidence.jsonl"
RUBRIC_PATH = SCRIPTS_DIR / "h5_rubric.md"

OUT_DIR = DATA_DIR / "inputs"

OUTPUT_FORMAT = """## Output format

Return a single JSON object inside ONE ```json fenced block, with this schema:

```json
{
  "annotations": [
    {
      "full_name": "<repo full name>",
      "verdicts": {
        "models": "TRUE|FALSE|AMBIGUOUS",
        "datasets": "TRUE|FALSE|AMBIGUOUS",
        "services": "TRUE|FALSE|AMBIGUOUS",
        "runtime": "TRUE|FALSE|AMBIGUOUS",
        "workflows": "TRUE|FALSE|AMBIGUOUS"
      },
      "reasons": {
        "models": "<≤15 words>",
        "datasets": "<≤15 words>",
        "services": "<≤15 words>",
        "runtime": "<≤15 words>",
        "workflows": "<≤15 words>"
      }
    },
    ...
  ]
}
```

Process EVERY repository in the input. Output exactly 30 entries. Do not output any prose before or after the json block."""


def split_rubric() -> tuple[str, str]:
    full = RUBRIC_PATH.read_text(encoding="utf-8")
    # Anchors begin at "## Calibration anchors"
    if "## Calibration anchors" in full:
        i = full.index("## Calibration anchors")
        rubric_only = full[:i].rstrip()
        anchors = full[i:]
    else:
        rubric_only = full
        anchors = ""
    return rubric_only, anchors


def load_evidence() -> list[dict]:
    rows = []
    with EVIDENCE_PATH.open() as fh:
        for line in fh:
            rows.append(json.loads(line))
    return rows


def render_evidence(rows: list[dict]) -> str:
    blocks = []
    for i, row in enumerate(rows, 1):
        sig = row["extracted_signals"]
        block = f"""### Repo {i:02d}: {row['full_name']} (stratum: {row['stratum']})

**Description**: {row['description']}
**Topics**: {', '.join(row['topics'][:10]) or '(none)'}
**Primary language**: {row['primary_language']}
**Stargazers**: {row['stargazers']}
**Root files** (top 30): {', '.join(row['root_files'][:30]) or '(empty)'}

**Tier-B extractor flags + evidence**:
- uses_models = {sig['models']['uses_models']} | model_ids = {sig['models']['model_ids']} | model_card_count = {sig['models']['model_card_count']} | linked_model_ids_count = {sig['models']['linked_model_ids_count']}
- uses_datasets = {sig['datasets']['uses_datasets']} | dataset_ids = {sig['datasets']['dataset_ids']} | dataset_card_count = {sig['datasets']['dataset_card_count']} | evaluation_dataset_ids_count = {sig['datasets']['evaluation_dataset_ids_count']}
- uses_services = {sig['services']['uses_services']} | service_providers = {sig['services']['service_providers']}
- uses_runtime = {sig['runtime']['uses_runtime']} | docker_images_count = {sig['runtime']['docker_images_count']} | dockerfile_paths = {sig['runtime']['dockerfile_paths']} | docker_images = {sig['runtime']['docker_images']}
- uses_workflows = {sig['workflows']['uses_workflows']} | workflow_files_count = {sig['workflows']['workflow_files_count']} | workflow_files_sample = {sig['workflows']['workflow_files_sample']}

**README excerpt** (first 2500 chars):
{row['readme_excerpt'][:2500] or '(no README)'}
"""
        blocks.append(block)
    return "\n---\n".join(blocks)


def build_prompt(include_anchors: bool, codex_mode: bool = False) -> str:
    rubric_only, anchors = split_rubric()
    evidence_rows = load_evidence()
    evidence_block = render_evidence(evidence_rows)

    pieces = [
        "# H5 Extractor-Precision Annotation Task",
        "",
        "You are an independent annotator validating a Tier-B extractor's per-class artifact-use signals against repository evidence. Read the rubric, then for each of the 30 repositories, judge whether the repo TRULY uses artifacts of each class.",
        "",
        rubric_only,
    ]
    if include_anchors:
        pieces += ["", anchors]
    pieces += [
        "",
        "## Repository evidence (n=30)",
        "",
        evidence_block,
        "",
        OUTPUT_FORMAT,
    ]
    if codex_mode:
        pieces.append("\nIMPORTANT for codex: Output ONLY the JSON. No markdown fences, no commentary. Pure JSON.")
    return "\n".join(pieces)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    llm_a = build_prompt(include_anchors=True, codex_mode=False)
    llm_b = build_prompt(include_anchors=False, codex_mode=False)
    llm_c = build_prompt(include_anchors=False, codex_mode=True)

    (OUT_DIR / "prompt_llm_a.md").write_text(llm_a, encoding="utf-8")
    (OUT_DIR / "prompt_llm_b.md").write_text(llm_b, encoding="utf-8")
    (OUT_DIR / "prompt_llm_c.txt").write_text(llm_c, encoding="utf-8")

    print(f"LLM-A (Opus + few-shot): {len(llm_a):,} chars / {len(llm_a)//4:,} tokens (rough)")
    print(f"LLM-B (Opus rubric-only): {len(llm_b):,} chars / {len(llm_b)//4:,} tokens")
    print(f"LLM-C (Codex rubric-only): {len(llm_c):,} chars / {len(llm_c)//4:,} tokens")


if __name__ == "__main__":
    main()
