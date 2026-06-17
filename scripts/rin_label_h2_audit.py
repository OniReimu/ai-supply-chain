#!/usr/bin/env python3
"""
RIN annotator A for H2 precision audit.

Uses rule-based classification with published HuggingFace and OpenAI/Anthropic
identifier conventions. This is intentionally independent from codex's LLM
judgment (annotator B) to give meaningful inter-annotator agreement.

Rules:
  MODEL id is TRUE if:
    - Matches `<org>/<name>` where both are HF-canonical (alphanumeric + dash/underscore/dot)
    - AND neither part is a known URL fragment (v1, api, hf-inference, inference)
    - AND name is not empty
    - OR matches hardcoded single-word shorthands (bert, gpt2, etc.)

  DATASET id is TRUE if:
    - Matches `<org>/<name>` with valid HF form
    - OR matches known canonical shortnames (squad, glue, wikitext, c4, etc.)
    - NOT if it's a URL fragment

  SERVICE id is TRUE if:
    - Matches known providers (openai, anthropic, cohere, google, replicate,
      together, huggingface, mistral, ollama, azure-openai, groq, fireworks,
      openrouter, aws-bedrock, vertex-ai, etc.)
    - NOT if it's a generic-looking short word that could be anything
"""

from __future__ import annotations

import json
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IN_PATH = PROJECT_ROOT / "data" / "h2_precision_audit" / "sample_120.jsonl"
OUT_PATH = PROJECT_ROOT / "data" / "h2_precision_audit" / "rin_labels.jsonl"

URL_FRAGMENTS = {
    "v1", "v2", "v3", "api", "hf-inference", "inference", "models",
    "datasets", "spaces", "tasks", "learn", "docs", "blog", "pricing",
    "resolve", "tree", "blob", "raw", "main",
}

MODEL_SHORTHAND = {
    "bert", "roberta", "distilbert", "albert", "xlnet",
    "gpt2", "gpt2-medium", "gpt2-large", "gpt2-xl",
    "t5-base", "t5-small", "t5-large",
}

DATASET_SHORTHAND = {
    "squad", "squad_v2", "glue", "wikitext", "c4", "imagenet",
    "cifar10", "cifar100", "mnist", "mmlu", "humaneval",
}

SERVICE_PROVIDERS = {
    "openai", "anthropic", "cohere", "google", "replicate",
    "together", "huggingface", "hugging-face", "mistral", "ollama",
    "azure-openai", "azure", "groq", "fireworks", "openrouter",
    "aws-bedrock", "bedrock", "vertex-ai", "vertexai", "vllm",
    "anyscale", "perplexity", "nvidia", "deepseek", "xai",
    "meta-llama", "perplexityai", "lmstudio",
}

HF_ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-.]*/[A-Za-z0-9][A-Za-z0-9_\-.]*$")
HF_SINGLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-.]*$")


def label_model(art_id: str) -> tuple[str, str]:
    if not art_id:
        return "FALSE", "empty"
    canon = art_id.lower()
    if canon in URL_FRAGMENTS:
        return "FALSE", "url-fragment"
    if "/" in canon:
        parts = canon.split("/", 1)
        if parts[0] in URL_FRAGMENTS or parts[1] in URL_FRAGMENTS:
            return "FALSE", f"contains-url-fragment:{parts[0]}/{parts[1]}"
        if not HF_ORG_NAME_RE.match(art_id):
            return "AMBIG", "malformed-org-name"
        return "TRUE", "hf-canonical-form"
    if canon in MODEL_SHORTHAND:
        return "TRUE", "known-shorthand"
    if HF_SINGLE_RE.match(art_id) and len(art_id) >= 3 and "-" not in art_id[:3]:
        # Plausible single-word shortname
        return "AMBIG", "single-word-plausible"
    return "AMBIG", "unclear-form"


def label_dataset(art_id: str) -> tuple[str, str]:
    if not art_id:
        return "FALSE", "empty"
    canon = art_id.lower()
    if canon in URL_FRAGMENTS:
        return "FALSE", "url-fragment"
    if canon in DATASET_SHORTHAND:
        return "TRUE", "canonical-shortname"
    if "/" in canon:
        parts = canon.split("/", 1)
        if parts[0] in URL_FRAGMENTS or parts[1] in URL_FRAGMENTS:
            return "FALSE", f"contains-url-fragment"
        if not HF_ORG_NAME_RE.match(art_id):
            return "AMBIG", "malformed-org-name"
        return "TRUE", "hf-canonical-form"
    if HF_SINGLE_RE.match(art_id) and len(art_id) >= 3:
        return "AMBIG", "single-word-plausible"
    return "AMBIG", "unclear-form"


def label_service(art_id: str) -> tuple[str, str]:
    if not art_id:
        return "FALSE", "empty"
    canon = art_id.lower().strip()
    if canon in SERVICE_PROVIDERS:
        return "TRUE", "known-provider"
    if canon in URL_FRAGMENTS:
        return "FALSE", "url-fragment"
    # Short noun-like tokens: plausible but unverifiable
    if len(canon) <= 3:
        return "AMBIG", "too-short-to-judge"
    if any(c in canon for c in "/:"):
        return "FALSE", "contains-path-separator"
    return "AMBIG", "unknown-provider"


def main():
    records = []
    with open(IN_PATH) as f:
        for line in f:
            r = json.loads(line)
            cls = r["artifact_class"]
            aid = r["artifact_id"]
            if cls == "model":
                label, reason = label_model(aid)
            elif cls == "dataset":
                label, reason = label_dataset(aid)
            elif cls == "service":
                label, reason = label_service(aid)
            else:
                label, reason = "AMBIG", "unknown-class"
            records.append({
                "instance_id": f"{r['repo']}:{cls}:{aid}",
                "label": label,
                "reason": reason,
            })

    with open(OUT_PATH, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    from collections import Counter
    dist = Counter(r["label"] for r in records)
    print(f"RIN labels: n={len(records)}")
    print(f"Distribution: {dict(dist)}")
    print(f"Saved: {OUT_PATH}")


if __name__ == "__main__":
    main()
