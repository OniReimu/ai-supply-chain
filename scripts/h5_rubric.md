# H5 Extractor Precision Rubric (frozen 2026-05-01)

## Task

For each repository, validate the Tier-B extractor's per-class `uses_X` signal against repo evidence. For each of the 5 classes, output `TRUE`/`FALSE`/`AMBIGUOUS` based on whether the repository actually uses artifacts of that class.

The annotator's verdict is then compared with the extractor's flag to compute per-class extractor precision (a True extractor flag confirmed by annotator) and recall (an annotator True case caught by the extractor).

## Class definitions

**uses_models** — TRUE if the repository loads, consumes, or fine-tunes any pretrained ML model checkpoint (from HuggingFace Hub, ModelScope, ONNX Hub, or any other source). Evidence: `from_pretrained(...)`, explicit model IDs in extracted list, README mentions a specific external model name being loaded, presence of model card links pointing to external models. FALSE if the repo only describes models it produces/publishes (not consumes), or describes a model architecture without loading any external checkpoint, or has no pretrained-model dependency.

**uses_datasets** — TRUE if the repository loads, references, or evaluates against any external dataset (HF Hub, TensorFlow Datasets, local fetched dataset, named benchmark). Evidence: `load_dataset(...)`, explicit dataset IDs, dataset card links, README evaluates on named benchmark like ImageNet/MMLU/etc. FALSE if the repo only publishes a dataset (not consumes) with no other dataset dependency.

**uses_services** — TRUE if the repository calls any external LLM API or hosted ML service. Evidence: imports of `openai`/`anthropic`/`google.genai`/`cohere`/`mistralai`/etc., service-provider names in extracted list, `client = OpenAI(...)`-style instantiation, README documents API key requirement for an LLM provider. FALSE if no API/service dependency.

**uses_runtime** — TRUE if the repository ships any Dockerfile, docker-compose.yml, or container-runtime configuration that defines a base image / container build. Evidence: `docker_images_count > 0`, dockerfile_paths non-empty, root-level `Dockerfile` in root_files, README has docker build/run instructions backed by an actual file. FALSE if no Dockerfile / no container config; vague "you may run in Docker" without a Dockerfile is FALSE.

**uses_workflows** — TRUE if the repository has at least one GitHub Actions workflow YAML file under `.github/workflows/`. Evidence: `workflow_files_count > 0`, workflow_files_sample non-empty, `.github/workflows/` directory in root_files. FALSE if no CI workflow file.

## Decision protocol

For each (repo, class), output:
```json
{"class": "models", "verdict": "TRUE|FALSE|AMBIGUOUS", "reason": "<1 short sentence>"}
```

`AMBIGUOUS` only when evidence is genuinely contradictory or insufficient (e.g., the extractor extracted a model_id but it appears only in a comment or test fixture, with no clear consume-pattern in code or README).

## Calibration anchors (few-shot for LLM-A only)

### Anchor 1 — Strong positive (uses_models TRUE)

Evidence: README says "Load LLaMA-2 weights from HuggingFace and fine-tune", model_ids contains `meta-llama/Llama-2-7b-hf`, model_card_count = 1.
Verdict: `{"class": "models", "verdict": "TRUE", "reason": "README explicitly loads LLaMA-2 from HF and extractor confirms with model_id"}`

### Anchor 2 — Strong negative (uses_runtime FALSE)

Evidence: docker_images_count = 0, dockerfile_paths = [], root_files contains README/setup.py/requirements.txt but no Dockerfile, README has no container instructions.
Verdict: `{"class": "runtime", "verdict": "FALSE", "reason": "No Dockerfile, no docker images, no container instructions"}`

### Anchor 3 — Producer-only (uses_models FALSE despite extractor TRUE)

Evidence: Repo is a model-architecture paper code release; extractor flagged uses_models=True because of its own model_card; but README describes the model the repo trains, not any external model loaded.
Verdict: `{"class": "models", "verdict": "FALSE", "reason": "Repo publishes its own model; no external pretrained model is loaded"}`

### Anchor 4 — Service via package import (uses_services TRUE)

Evidence: service_providers = ["openai"], README mentions "Set OPENAI_API_KEY before running", code imports `from openai import OpenAI`.
Verdict: `{"class": "services", "verdict": "TRUE", "reason": "Direct openai client import + API key requirement in README"}`

### Anchor 5 — Workflow file but no actual CI (uses_workflows TRUE — defining presence)

Evidence: workflow_files_count = 1, workflow_files_sample = [".github/workflows/lint.yml"].
Verdict: `{"class": "workflows", "verdict": "TRUE", "reason": "GitHub Actions workflow file present"}`
