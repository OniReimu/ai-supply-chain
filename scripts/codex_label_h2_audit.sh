#!/usr/bin/env bash
# Submit H2 precision audit items to codex exec for annotation.
# All token cost is external (OpenAI API), not Claude session.
# Usage: bash scripts/codex_label_h2_audit.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IN_FILE="$ROOT/data/h2_precision_audit/sample_120.jsonl"
OUT_FILE="$ROOT/data/h2_precision_audit/codex_labels.jsonl"
LOG="$ROOT/data/h2_precision_audit/codex_exec.log"

# Build the labeling prompt with all 120 items inline
PROMPT_FILE=$(mktemp)
cat > "$PROMPT_FILE" <<'PROMPT_HEADER'
You are annotating artifact-extraction precision for an ICSE paper on AI supply
chain observability. For each "marginal discovery" (artifact that was detected
under a looser scan budget but not under a tighter one), decide whether the
detected artifact_id is a VALID instance of the stated artifact_class.

Decision rubric:
  - TRUE   : artifact_id is a plausible real identifier of the class.
             Examples: "meta-llama/Llama-2-7b" (model), "squad" (dataset),
             "openai" (service_provider).
  - FALSE  : clearly a false-positive extraction. URL path fragments
             ("v1/models", "hf-inference/models"), regex-matched generic
             tokens, structurally invalid HuggingFace IDs.
  - AMBIG  : cannot determine without deeper inspection (e.g., ID format
             plausible but unverifiable, or class could be wrong).

Output requirements:
  Emit one JSON object per line, in the SAME ORDER as the input items.
  Each line: {"instance_id": "...", "label": "TRUE|FALSE|AMBIG", "reason": "short-phrase"}

Do not emit any other prose, only the JSONL lines. Do not include a trailing summary.

Items to label:
PROMPT_HEADER

# Append each item as a compact JSON line with only the decision-relevant fields
python3 -c "
import json
with open('$IN_FILE') as f:
    for line in f:
        r = json.loads(line)
        # Keep it terse for prompt token budget
        print(json.dumps({
            'instance_id': r.get('repo','') + ':' + r['artifact_class'] + ':' + r['artifact_id'],
            'class': r['artifact_class'],
            'id': r['artifact_id'],
            'transition': r['transition'],
        }))
" >> "$PROMPT_FILE"

echo "Submitting 120 items to codex exec..." >&2
codex exec - < "$PROMPT_FILE" > "$OUT_FILE" 2>"$LOG"

n_lines=$(wc -l < "$OUT_FILE" | tr -d ' ')
echo "Codex produced $n_lines lines -> $OUT_FILE" >&2
echo "Log: $LOG" >&2

rm -f "$PROMPT_FILE"
