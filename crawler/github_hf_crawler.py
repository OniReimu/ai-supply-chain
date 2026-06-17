#!/usr/bin/env python3
"""API-first data collection scaffold for the AI supply chain experiment."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


GITHUB_API = "https://api.github.com"
GITHUB_RAW = "https://raw.githubusercontent.com"
HF_API = "https://huggingface.co/api"
FIRECRAWL_API = "https://api.firecrawl.dev/v2"
USER_AGENT = "ai-supply-chain-crawler/0.1"
DEFAULT_HTTP_TIMEOUT_SECONDS = 30.0

MANIFEST_FILES = {
    "requirements.txt",
    "pyproject.toml",
    "environment.yml",
    "environment.yaml",
    "setup.py",
    "setup.cfg",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
}

INTERESTING_SUFFIXES = {
    ".py",
    ".ipynb",
    ".toml",
    ".json",
    ".yml",
    ".yaml",
    ".txt",
    ".md",
}

INTERESTING_PATH_KEYWORDS = (
    "train",
    "infer",
    "eval",
    "model",
    "dataset",
    "prompt",
    "config",
    "workflow",
)

PATTERNS = {
    "model_ids": [
        re.compile(r"""from_pretrained\(\s*["']([^"']+)["']"""),
        re.compile(
            r"""huggingface\.co/(?!(?:datasets|spaces|collections|docs|tasks|models|papers|blog|api|front|learn|join|settings)/)([^/\s"']+/[^/\s"']+)"""
        ),
    ],
    "dataset_ids": [
        re.compile(r"""load_dataset\(\s*["']([^"']+)["']"""),
        re.compile(r"""huggingface\.co/datasets/([^/\s"']+/[^/\s"']+)"""),
    ],
    "python_imports": [
        re.compile(r"""^\s*(?:from|import)\s+([a-zA-Z0-9_\.]+)""", re.MULTILINE),
    ],
}

DOCKER_FROM_RE = re.compile(
    r"""^\s*FROM\s+([^\s]+)(?:\s+AS\s+([A-Za-z0-9._-]+))?""",
    re.MULTILINE,
)
EVALUATION_PATH_RE = re.compile(
    r"""(?:^|[/_.-])(?:eval(?:uation)?s?|benchmark(?:s)?|leaderboard|lm-eval|deepeval)(?:$|[/_.-])""",
    re.IGNORECASE,
)

SERVICE_IMPORT_MAP = {
    "openai": "openai",
    "anthropic": "anthropic",
    "google.generativeai": "google_genai",
    "google.genai": "google_genai",
    "cohere": "cohere",
    "mistralai": "mistral",
    "langchain_openai": "openai",
    "langchain_anthropic": "anthropic",
}

GITHUB_REPO_LINK_RE = re.compile(r"""https?://github\.com/([^/?#]+/[^/?#]+)""")
ARXIV_LINK_RE = re.compile(r"""https?://arxiv\.org/(?:abs|pdf)/([0-9]+\.[0-9]+)""")
HEADING_RE = re.compile(r"""^\s{0,3}#{1,6}\s+(.+?)\s*$""", re.MULTILINE)

ENV_LOADED = False
HF_RESERVED_SEGMENTS = {
    "datasets",
    "spaces",
    "collections",
    "docs",
    "tasks",
    "models",
    "papers",
    "blog",
    "api",
    "front",
    "inference",
    "learn",
    "join",
    "settings",
}
HF_INVALID_PREFIXES = HF_RESERVED_SEGMENTS | {
    "actions",
    "binary",
    "dev",
    "directory",
    "e2e",
    "path",
    "pull",
    "releases",
}
HF_PLACEHOLDER_SEGMENTS = {
    "dataset",
    "dataset_id",
    "dataset_name",
    "directory",
    "filename",
    "model",
    "model_id",
    "model_name",
    "my_dataset_name",
    "new_config_dir",
    "organization",
    "path",
    "repo",
    "repo_id",
    "user",
    "username",
    "your_model_save_path",
}
HF_SPLIT_OR_CONFIG_NAMES = {
    "default",
    "test",
    "train",
    "validation",
}
HF_FILELIKE_SUFFIXES = (
    ".bin",
    ".bmp",
    ".ckpt",
    ".csv",
    ".gif",
    ".html",
    ".ipynb",
    ".jpeg",
    ".jpg",
    ".json",
    ".jsonl",
    ".md",
    ".parquet",
    ".pdf",
    ".png",
    ".pt",
    ".py",
    ".safetensors",
    ".sh",
    ".tar",
    ".tgz",
    ".toml",
    ".tsv",
    ".txt",
    ".yaml",
    ".yml",
    ".zip",
)
HF_ID_SEGMENT_RE = re.compile(r"""^[A-Za-z0-9][A-Za-z0-9._-]*$""")
DATASET_ROLE_PATTERNS: dict[str, tuple[tuple[re.Pattern[str], int], ...]] = {
    "training": (
        (re.compile(r"""\bdataset used to train\b""", re.IGNORECASE), 6),
        (re.compile(r"""\bused to train\b""", re.IGNORECASE), 5),
        (re.compile(r"""\btrained on\b""", re.IGNORECASE), 5),
        (re.compile(r"""\bpretrain(?:ed|ing)?\b""", re.IGNORECASE), 4),
        (re.compile(r"""\bfinetun(?:e|ed|ing)\b""", re.IGNORECASE), 4),
        (re.compile(r"""\binstruction[- ]tun(?:e|ed|ing)\b""", re.IGNORECASE), 4),
        (re.compile(r"""\btraining data\b""", re.IGNORECASE), 4),
        (re.compile(r"""\bdata mixture\b""", re.IGNORECASE), 3),
        (re.compile(r"""\bcorpus\b""", re.IGNORECASE), 2),
    ),
    "evaluation": (
        (re.compile(r"""\bevaluation results?\b""", re.IGNORECASE), 6),
        (re.compile(r"""\bleaderboard\b""", re.IGNORECASE), 5),
        (re.compile(r"""\bbenchmark(?:s)?\b""", re.IGNORECASE), 4),
        (re.compile(r"""\bzero-shot\b""", re.IGNORECASE), 4),
        (re.compile(r"""\bfew-shot\b""", re.IGNORECASE), 4),
        (re.compile(r"""\bvalidation\b""", re.IGNORECASE), 3),
        (re.compile(r"""\bunseen tasks?\b""", re.IGNORECASE), 3),
        (re.compile(r"""\beval(?:uation)?\b""", re.IGNORECASE), 3),
        (re.compile(r"""\bmetrics?\b""", re.IGNORECASE), 2),
        (re.compile(r"""\bscores?\b""", re.IGNORECASE), 2),
        (re.compile(r"""\bresults?\b""", re.IGNORECASE), 1),
    ),
}

REPO_EDGE_FIELD_SPECS: dict[str, dict[str, str]] = {
    "requirements_packages": {
        "target_type": "package",
        "relation": "depends_on_package",
        "evidence_kind": "requirements_manifest",
    },
    "pyproject_packages": {
        "target_type": "package",
        "relation": "depends_on_package",
        "evidence_kind": "pyproject_manifest",
    },
    "model_ids": {
        "target_type": "model",
        "relation": "references_model",
        "evidence_kind": "source_pattern",
    },
    "dataset_ids": {
        "target_type": "dataset",
        "relation": "references_dataset",
        "evidence_kind": "source_pattern",
    },
    "service_providers": {
        "target_type": "service",
        "relation": "references_service",
        "evidence_kind": "import_pattern",
    },
    "docker_images": {
        "target_type": "runtime_image",
        "relation": "executes_in_runtime",
        "evidence_kind": "container_manifest",
    },
    "workflow_files": {
        "target_type": "workflow",
        "relation": "uses_workflow",
        "evidence_kind": "workflow_file",
    },
    "evaluation_artifacts": {
        "target_type": "evaluation_artifact",
        "relation": "references_evaluation_artifact",
        "evidence_kind": "path_heuristic",
    },
}

CARD_EDGE_FIELD_SPECS: dict[str, dict[str, str]] = {
    "linked_model_ids": {
        "target_type": "model",
        "relation": "links_to_model",
    },
    "linked_dataset_ids": {
        "target_type": "dataset",
        "relation": "links_to_dataset",
    },
    "training_dataset_ids": {
        "target_type": "dataset",
        "relation": "trained_on_dataset",
    },
    "evaluation_dataset_ids": {
        "target_type": "dataset",
        "relation": "evaluated_on_dataset",
    },
    "other_dataset_ids": {
        "target_type": "dataset",
        "relation": "links_to_dataset",
    },
    "linked_space_ids": {
        "target_type": "space",
        "relation": "links_to_space",
    },
    "linked_collection_ids": {
        "target_type": "collection",
        "relation": "links_to_collection",
    },
    "task_slugs": {
        "target_type": "task",
        "relation": "declares_task",
    },
    "hf_paper_ids": {
        "target_type": "hf_paper",
        "relation": "links_to_hf_paper",
    },
    "github_repo_ids": {
        "target_type": "github_repo",
        "relation": "links_to_github_repo",
    },
    "arxiv_ids": {
        "target_type": "arxiv_paper",
        "relation": "links_to_arxiv_paper",
    },
}


@dataclass
class HttpClient:
    base_url: str
    token: str | None = None
    pause_seconds: float = 0.2
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        payload = self.get(path, params=params)
        return json.loads(payload.decode("utf-8"))

    def post_json(self, path: str, payload: dict[str, Any]) -> Any:
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(content_type="application/json"),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                data = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} for {self.base_url + path}: {body}") from exc
        time.sleep(self.pause_seconds)
        return json.loads(data.decode("utf-8"))

    def get(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        url = self.base_url + path
        if params:
            query = urllib.parse.urlencode(params, doseq=True)
            url = f"{url}?{query}"
        request = urllib.request.Request(url, headers=self._headers())
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                data = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} for {url}: {body}") from exc
        time.sleep(self.pause_seconds)
        return data

    def _headers(self, content_type: str | None = None) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if content_type:
            headers["Content-Type"] = content_type
        if self.base_url.startswith(GITHUB_API):
            headers["Accept"] = "application/vnd.github+json"
        if self.base_url.startswith(HF_API):
            headers["Accept"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers


def build_github_client() -> HttpClient:
    load_local_env()
    timeout = float(os.getenv("GITHUB_HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT_SECONDS))
    return HttpClient(GITHUB_API, token=os.getenv("GITHUB_TOKEN"), timeout_seconds=timeout)


def build_hf_client() -> HttpClient:
    load_local_env()
    timeout = float(os.getenv("HF_HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT_SECONDS))
    return HttpClient(HF_API, token=os.getenv("HF_TOKEN"), timeout_seconds=timeout)


def build_firecrawl_client() -> HttpClient:
    load_local_env()
    token = os.getenv("FIRECRAWL_API_KEY")
    if not token:
        raise RuntimeError("FIRECRAWL_API_KEY is not set")
    timeout = float(os.getenv("FIRECRAWL_HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT_SECONDS))
    return HttpClient(FIRECRAWL_API, token=token, timeout_seconds=timeout)


def resolve_firecrawl_backend(preferred: str) -> str:
    if preferred == "auto":
        return "cli" if shutil.which("firecrawl") else "api"
    return preferred


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def load_local_env() -> None:
    global ENV_LOADED
    if ENV_LOADED:
        return
    candidates = [
        Path.cwd() / ".env",
        Path(__file__).resolve().parents[2] / ".env",
    ]
    for env_path in candidates:
        if not env_path.exists():
            continue
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)
        break
    ENV_LOADED = True


def write_json(path: Path, payload: Any) -> None:
    ensure_parent(path)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    ensure_parent(path)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


def normalize_limit(value: int | None) -> int | None:
    if value is None or value <= 0:
        return None
    return value


def maybe_limit(values: list[Any], max_items: int | None) -> list[Any]:
    if max_items is None:
        return values
    return values[:max_items]


def normalize_import(name: str) -> str:
    return name.strip().split(".")[0] if name else name


def parse_requirements(content: str) -> list[str]:
    packages: list[str] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-r "):
            continue
        package = re.split(r"[<>=\[\s]", line, maxsplit=1)[0].strip()
        if package:
            packages.append(package.lower())
    return sorted(set(packages))


def parse_pyproject_dependencies(content: str) -> list[str]:
    packages: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if " = " not in stripped:
            continue
        if stripped.startswith("["):
            continue
        key = stripped.split("=", 1)[0].strip().strip('"').strip("'")
        if re.fullmatch(r"[A-Za-z0-9_.\-]+", key):
            packages.append(key.lower())
    return sorted(set(packages))


def looks_interesting(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if name in MANIFEST_FILES:
        return True
    if path.startswith(".github/workflows/"):
        return True
    suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if suffix not in INTERESTING_SUFFIXES:
        return False
    lower_path = path.lower()
    return any(keyword in lower_path for keyword in INTERESTING_PATH_KEYWORDS)


def extract_docker_images(content: str) -> list[str]:
    images: list[str] = []
    stage_aliases: set[str] = set()
    for image_ref, alias in DOCKER_FROM_RE.findall(content):
        candidate = image_ref.strip()
        if not candidate or "$" in candidate:
            if alias:
                stage_aliases.add(alias.strip())
            continue
        if candidate in stage_aliases:
            if alias:
                stage_aliases.add(alias.strip())
            continue
        images.append(candidate)
        if alias:
            stage_aliases.add(alias.strip())
    return sorted(set(images))


def extract_signals(path: str, content: str) -> dict[str, Any]:
    signals: dict[str, Any] = {
        "requirements_packages": [],
        "pyproject_packages": [],
        "python_imports": [],
        "model_ids": [],
        "dataset_ids": [],
        "service_providers": [],
        "docker_images": [],
        "workflow_files": [],
        "evaluation_artifacts": [],
    }

    filename = path.rsplit("/", 1)[-1]
    if filename == "requirements.txt":
        signals["requirements_packages"] = parse_requirements(content)
    if filename == "pyproject.toml":
        signals["pyproject_packages"] = parse_pyproject_dependencies(content)
    is_docker_manifest = filename == "Dockerfile" or filename.lower().startswith("dockerfile")
    if path.startswith(".github/workflows/") and filename.endswith((".yml", ".yaml")):
        signals["workflow_files"] = [path]
    if EVALUATION_PATH_RE.search(path):
        signals["evaluation_artifacts"] = [path]

    raw_imports: list[str] = []
    for pattern in PATTERNS["python_imports"]:
        raw_imports.extend(match.strip() for match in pattern.findall(content))
    signals["python_imports"].extend(normalize_import(name) for name in raw_imports)

    for pattern in PATTERNS["model_ids"]:
        signals["model_ids"].extend(pattern.findall(content))
    for pattern in PATTERNS["dataset_ids"]:
        signals["dataset_ids"].extend(pattern.findall(content))
    if is_docker_manifest:
        signals["docker_images"].extend(extract_docker_images(content))

    services = set()
    for raw_name in raw_imports:
        if raw_name in SERVICE_IMPORT_MAP:
            services.add(SERVICE_IMPORT_MAP[raw_name])
            continue
        normalized = normalize_import(raw_name)
        if normalized in SERVICE_IMPORT_MAP:
            services.add(SERVICE_IMPORT_MAP[normalized])
    signals["service_providers"] = sorted(services)

    signals["python_imports"] = sorted(set(signals["python_imports"]))
    signals["model_ids"] = sorted(clean_hf_ids(signals["model_ids"]))
    signals["dataset_ids"] = sorted(clean_hf_ids(signals["dataset_ids"]))
    signals["docker_images"] = sorted(set(signals["docker_images"]))
    signals["workflow_files"] = sorted(set(signals["workflow_files"]))
    signals["evaluation_artifacts"] = sorted(set(signals["evaluation_artifacts"]))
    return signals


def clean_hf_ids(values: list[str]) -> set[str]:
    cleaned: set[str] = set()
    for value in values:
        candidate = sanitize_hf_id(value)
        if not looks_like_hf_repo_id(candidate):
            continue
        cleaned.add(candidate)
    return cleaned


def looks_like_hf_repo_id(candidate: str) -> bool:
    if not candidate or candidate.count("/") != 1:
        return False
    if re.search(r"\s", candidate):
        return False
    if any(token in candidate for token in ("\\", "*", "$", "<", ">", "|", "://")):
        return False
    if ":" in candidate:
        return False

    owner, name = candidate.split("/", 1)
    owner_lower = owner.lower()
    name_lower = name.lower()

    if owner_lower in HF_INVALID_PREFIXES or owner_lower in HF_PLACEHOLDER_SEGMENTS:
        return False
    if name_lower in HF_PLACEHOLDER_SEGMENTS or name_lower in HF_SPLIT_OR_CONFIG_NAMES:
        return False
    if not HF_ID_SEGMENT_RE.fullmatch(owner) or not HF_ID_SEGMENT_RE.fullmatch(name):
        return False
    if owner_lower.endswith(HF_FILELIKE_SUFFIXES) or name_lower.endswith(HF_FILELIKE_SUFFIXES):
        return False
    if len(owner) == 1 and name_lower in {"datasets", "models", "runs", "new"}:
        return False
    return True


def sanitize_hf_id(value: str) -> str:
    candidate = value.strip().strip("/")
    candidate = candidate.strip("()[]{}<>'\"`.,;:!")
    candidate = candidate.removeprefix("datasets/")
    candidate = candidate.split("#", 1)[0]
    candidate = candidate.split("?", 1)[0]
    candidate = candidate.split("@", 1)[0]
    return candidate


def summarize_hf_tags(tags: list[str]) -> dict[str, list[str]]:
    groups = {
        "license_tags": [],
        "language_tags": [],
        "library_tags": [],
        "size_tags": [],
        "dataset_tags": [],
        "base_model_tags": [],
        "arxiv_tags": [],
    }
    for tag in tags:
        if tag.startswith("license:"):
            groups["license_tags"].append(tag.removeprefix("license:"))
        elif tag.startswith("language:"):
            groups["language_tags"].append(tag.removeprefix("language:"))
        elif tag.startswith("library:"):
            groups["library_tags"].append(tag.removeprefix("library:"))
        elif tag.startswith("size_categories:"):
            groups["size_tags"].append(tag.removeprefix("size_categories:"))
        elif tag.startswith("dataset:") or tag.startswith("source_datasets:"):
            groups["dataset_tags"].append(tag.split(":", 1)[1])
        elif tag.startswith("base_model:"):
            groups["base_model_tags"].append(tag.removeprefix("base_model:"))
        elif tag.startswith("arxiv:"):
            groups["arxiv_tags"].append(tag.removeprefix("arxiv:"))
    return {key: sorted(set(values)) for key, values in groups.items()}


def extract_first_match(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text, flags=re.MULTILINE)
    if not match:
        return None
    return match.group(1).strip()


def extract_download_count(markdown: str) -> int | None:
    match = re.search(r"""Downloads last month\s*([\d,]+)""", markdown, flags=re.IGNORECASE)
    if not match:
        return None
    return int(match.group(1).replace(",", ""))


def parse_huggingface_link(link: str) -> tuple[str, str] | None:
    parsed = urllib.parse.urlparse(link)
    if parsed.netloc not in {"huggingface.co", "www.huggingface.co"}:
        return None
    segments = [segment for segment in parsed.path.split("/") if segment]
    if not segments:
        return None
    first = segments[0]
    if first == "datasets" and len(segments) >= 3:
        return ("dataset", f"{segments[1]}/{segments[2]}")
    if first == "spaces" and len(segments) >= 3:
        return ("space", f"{segments[1]}/{segments[2]}")
    if first == "collections" and len(segments) >= 3:
        return ("collection", f"{segments[1]}/{segments[2]}")
    if first == "tasks" and len(segments) >= 2:
        return ("task", segments[1])
    if first == "papers" and len(segments) >= 2:
        return ("paper", segments[1])
    if first in HF_RESERVED_SEGMENTS:
        return None
    if len(segments) >= 2:
        return ("model", f"{segments[0]}/{segments[1]}")
    return None


def extract_hf_link_entities(links: list[str]) -> dict[str, list[str]]:
    values: dict[str, set[str]] = {
        "linked_model_ids": set(),
        "linked_dataset_ids": set(),
        "linked_space_ids": set(),
        "linked_collection_ids": set(),
        "task_slugs": set(),
        "hf_paper_ids": set(),
    }
    for link in links:
        parsed = parse_huggingface_link(link)
        if parsed is None:
            continue
        entity_type, entity_id = parsed
        normalized_id = sanitize_hf_id(entity_id)
        if not normalized_id:
            continue
        if entity_type == "model":
            values["linked_model_ids"].add(normalized_id)
        elif entity_type == "dataset":
            values["linked_dataset_ids"].add(normalized_id)
        elif entity_type == "space":
            values["linked_space_ids"].add(normalized_id)
        elif entity_type == "collection":
            values["linked_collection_ids"].add(normalized_id)
        elif entity_type == "task":
            values["task_slugs"].add(normalized_id)
        elif entity_type == "paper":
            values["hf_paper_ids"].add(normalized_id)
    return {key: sorted(entity_ids) for key, entity_ids in values.items()}


def extract_hf_dataset_links(links: list[str]) -> dict[str, list[str]]:
    dataset_links: dict[str, set[str]] = {}
    for link in links:
        parsed = parse_huggingface_link(link)
        if parsed is None:
            continue
        entity_type, entity_id = parsed
        if entity_type != "dataset":
            continue
        normalized_id = sanitize_hf_id(entity_id)
        if not normalized_id:
            continue
        dataset_links.setdefault(normalized_id, set()).add(link)
    return {dataset_id: sorted(values) for dataset_id, values in dataset_links.items()}


def find_latest_heading(markdown: str, offset: int) -> str:
    heading = ""
    for match in HEADING_RE.finditer(markdown):
        if match.start() > offset:
            break
        heading = match.group(1).strip()
    return heading


def extract_dataset_context_windows(markdown: str, dataset_id: str, urls: list[str], window: int = 240) -> list[str]:
    needles = [
        *urls,
        f"/datasets/{dataset_id}",
        dataset_id,
        dataset_id.rsplit("/", 1)[-1],
    ]
    contexts: list[str] = []
    seen_spans: set[tuple[int, int]] = set()
    for needle in needles:
        if not needle:
            continue
        start = 0
        while True:
            index = markdown.find(needle, start)
            if index == -1:
                break
            span = (max(0, index - window), min(len(markdown), index + len(needle) + window))
            if span not in seen_spans:
                seen_spans.add(span)
                heading = find_latest_heading(markdown, index)
                snippet = markdown[span[0] : span[1]].strip()
                contexts.append(f"{heading}\n{snippet}" if heading else snippet)
            start = index + len(needle)
    return contexts


def score_dataset_contexts(contexts: list[str], role: str) -> int:
    score = 0
    for context in contexts:
        for pattern, weight in DATASET_ROLE_PATTERNS[role]:
            if pattern.search(context):
                score += weight
    return score


def classify_dataset_link_roles(markdown: str, links: list[str]) -> dict[str, Any]:
    dataset_links = extract_hf_dataset_links(links)
    role_buckets: dict[str, Any] = {
        "training_dataset_ids": [],
        "evaluation_dataset_ids": [],
        "other_dataset_ids": [],
        "dataset_link_roles": {},
    }
    for dataset_id, urls in dataset_links.items():
        contexts = extract_dataset_context_windows(markdown, dataset_id, urls)
        scores = {
            "training": score_dataset_contexts(contexts, "training"),
            "evaluation": score_dataset_contexts(contexts, "evaluation"),
        }
        best_role = "other"
        if max(scores.values()) > 0:
            if scores["training"] > scores["evaluation"]:
                best_role = "training"
            elif scores["evaluation"] > scores["training"]:
                best_role = "evaluation"
        role_buckets[f"{best_role}_dataset_ids"].append(dataset_id)
        role_buckets["dataset_link_roles"][dataset_id] = best_role
    for bucket_name in ("training_dataset_ids", "evaluation_dataset_ids", "other_dataset_ids"):
        role_buckets[bucket_name] = sorted(role_buckets[bucket_name])
    return role_buckets


def extract_github_repo_ids(links: list[str]) -> list[str]:
    values: set[str] = set()
    for link in links:
        match = GITHUB_REPO_LINK_RE.match(link)
        if not match:
            continue
        values.add(match.group(1))
    return sorted(values)


def extract_arxiv_ids(links: list[str], markdown: str) -> list[str]:
    values = {match.group(1) for link in links if (match := ARXIV_LINK_RE.match(link))}
    values.update(re.findall(r"""arXiv[:\s]+([0-9]+\.[0-9]+)""", markdown, flags=re.IGNORECASE))
    return sorted(values)


def summarize_firecrawl_capture(capture: dict[str, Any], artifact_type: str) -> dict[str, Any]:
    markdown = capture.get("markdown", "") or ""
    metadata = capture.get("metadata", {}) or {}
    links = capture.get("links", []) or []
    hf_entities = extract_hf_link_entities(links)
    dataset_roles = classify_dataset_link_roles(markdown, links)
    headings = [heading.strip() for heading in HEADING_RE.findall(markdown)]
    lowered_headings = [heading.lower() for heading in headings]
    status_code = metadata.get("statusCode")
    error = metadata.get("error")
    inaccessible = status_code in {401, 403, 404} or bool(error)
    return {
        "artifact_type": artifact_type,
        "status_code": status_code,
        "accessible": not inaccessible,
        "error": error,
        "title": metadata.get("title"),
        "markdown_chars": len(markdown),
        "link_count": len(links),
        "headings": headings[:20],
        "has_training_section": any("training" in heading for heading in lowered_headings),
        "has_evaluation_section": any("evaluation" in heading for heading in lowered_headings),
        "has_limitations_section": any("limitation" in heading for heading in lowered_headings),
        "has_intended_use_section": any("intended use" in heading or heading == "use" for heading in lowered_headings),
        "mentions_inference_providers": "Inference Providers" in markdown,
        "mentions_safetensors": "Safetensors" in markdown,
        "downloads_last_month": extract_download_count(markdown),
        "model_size_text": extract_first_match(r"""Model size\s+([^\n]+)""", markdown),
        "tensor_type_text": extract_first_match(r"""Tensor type\s+([^\n]+)""", markdown),
        "linked_model_ids": hf_entities["linked_model_ids"],
        "linked_dataset_ids": hf_entities["linked_dataset_ids"],
        "training_dataset_ids": dataset_roles["training_dataset_ids"],
        "evaluation_dataset_ids": dataset_roles["evaluation_dataset_ids"],
        "other_dataset_ids": dataset_roles["other_dataset_ids"],
        "dataset_link_roles": dataset_roles["dataset_link_roles"],
        "linked_space_ids": hf_entities["linked_space_ids"],
        "linked_collection_ids": hf_entities["linked_collection_ids"],
        "task_slugs": hf_entities["task_slugs"],
        "hf_paper_ids": hf_entities["hf_paper_ids"],
        "arxiv_ids": extract_arxiv_ids(links, markdown),
        "github_repo_ids": extract_github_repo_ids(links),
    }


def build_hf_card_summary(
    model_cards: list[dict[str, Any]],
    dataset_cards: list[dict[str, Any]],
) -> dict[str, Any]:
    all_cards = model_cards + dataset_cards
    accessible_ids = [card["id"] for card in all_cards if card.get("analysis", {}).get("accessible")]
    inaccessible_ids = [card["id"] for card in all_cards if not card.get("analysis", {}).get("accessible")]
    return {
        "accessible_card_ids": sorted(accessible_ids),
        "inaccessible_card_ids": sorted(inaccessible_ids),
        "task_slugs": sorted(
            {
                slug
                for card in all_cards
                for slug in card.get("analysis", {}).get("task_slugs", [])
            }
        ),
        "linked_model_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("linked_model_ids", [])
            }
        ),
        "linked_dataset_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("linked_dataset_ids", [])
            }
        ),
        "training_dataset_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("training_dataset_ids", [])
            }
        ),
        "evaluation_dataset_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("evaluation_dataset_ids", [])
            }
        ),
        "other_dataset_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("other_dataset_ids", [])
            }
        ),
        "linked_space_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("linked_space_ids", [])
            }
        ),
        "linked_collection_ids": sorted(
            {
                artifact_id
                for card in all_cards
                for artifact_id in card.get("analysis", {}).get("linked_collection_ids", [])
            }
        ),
        "arxiv_ids": sorted(
            {
                arxiv_id
                for card in all_cards
                for arxiv_id in card.get("analysis", {}).get("arxiv_ids", [])
            }
        ),
        "github_repo_ids": sorted(
            {
                repo_id
                for card in all_cards
                for repo_id in card.get("analysis", {}).get("github_repo_ids", [])
            }
        ),
        "cards_with_evaluation_section": sorted(
            [
                card["id"]
                for card in all_cards
                if card.get("analysis", {}).get("has_evaluation_section")
            ]
        ),
        "cards_with_limitations_section": sorted(
            [
                card["id"]
                for card in all_cards
                if card.get("analysis", {}).get("has_limitations_section")
            ]
        ),
    }


def infer_hf_artifact_type_from_url(url: str) -> str | None:
    if "/datasets/" in url:
        return "dataset"
    if url.startswith("https://huggingface.co/") or url.startswith("http://huggingface.co/"):
        return "model"
    return None


def merge_signal_dicts(items: list[dict[str, Any]]) -> dict[str, Any]:
    merged: dict[str, set[str]] = {
        "requirements_packages": set(),
        "pyproject_packages": set(),
        "python_imports": set(),
        "model_ids": set(),
        "dataset_ids": set(),
        "service_providers": set(),
        "docker_images": set(),
        "workflow_files": set(),
        "evaluation_artifacts": set(),
    }
    for item in items:
        for key, values in item.items():
            merged[key].update(values)
    return {key: sorted(values) for key, values in merged.items()}


def build_file_dependency_evidence(
    repo_full_name: str,
    path: str,
    kind: str,
    signals: dict[str, Any],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for field, spec in REPO_EDGE_FIELD_SPECS.items():
        for value in signals.get(field, []):
            key = (field, value)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "scope": "repository",
                    "repo_full_name": repo_full_name,
                    "source_type": "repo_file",
                    "source_id": path,
                    "source_kind": kind,
                    "relation": spec["relation"],
                    "target_type": spec["target_type"],
                    "target_id": value,
                    "evidence_field": field,
                    "evidence_kind": spec["evidence_kind"],
                }
            )
    return rows


def build_repository_dependency_edges(
    repo_full_name: str,
    evidence_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in evidence_rows:
        key = (row["relation"], row["target_type"], row["target_id"])
        if key not in grouped:
            grouped[key] = {
                "scope": "repository",
                "repo_full_name": repo_full_name,
                "source_type": "repo",
                "source_id": repo_full_name,
                "relation": row["relation"],
                "target_type": row["target_type"],
                "target_id": row["target_id"],
                "evidence_count": 0,
                "evidence_paths": set(),
                "source_kinds": set(),
                "evidence_fields": set(),
            }
        grouped[key]["evidence_count"] += 1
        grouped[key]["evidence_paths"].add(row["source_id"])
        grouped[key]["source_kinds"].add(row["source_kind"])
        grouped[key]["evidence_fields"].add(row["evidence_field"])

    edges: list[dict[str, Any]] = []
    for edge in grouped.values():
        edges.append(
            {
                **{key: value for key, value in edge.items() if key not in {"evidence_paths", "source_kinds", "evidence_fields"}},
                "evidence_paths": sorted(edge["evidence_paths"]),
                "source_kinds": sorted(edge["source_kinds"]),
                "evidence_fields": sorted(edge["evidence_fields"]),
            }
        )
    return sorted(edges, key=lambda item: (item["relation"], item["target_type"], item["target_id"]))


def build_card_dependency_edges(
    repo_full_name: str,
    model_cards: list[dict[str, Any]],
    dataset_cards: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for card in model_cards + dataset_cards:
        analysis = card.get("analysis", {})
        source_type = analysis.get("artifact_type") or "artifact"
        source_id = card.get("id")
        if not source_id:
            continue
        for field, spec in CARD_EDGE_FIELD_SPECS.items():
            for target_id in analysis.get(field, []):
                key = (source_type, source_id, spec["relation"], spec["target_type"], target_id)
                if key in seen:
                    continue
                seen.add(key)
                edges.append(
                    {
                        "scope": "artifact_card",
                        "repo_full_name": repo_full_name,
                        "source_type": source_type,
                        "source_id": source_id,
                        "relation": spec["relation"],
                        "target_type": spec["target_type"],
                        "target_id": target_id,
                        "evidence_field": field,
                        "source_url": card.get("url"),
                    }
                )
    return sorted(edges, key=lambda item: (item["source_type"], item["source_id"], item["relation"], item["target_type"], item["target_id"]))


def summarize_dependency_outputs(
    file_signal_records: list[dict[str, Any]],
    dependency_evidence: list[dict[str, Any]],
    repository_edges: list[dict[str, Any]],
    artifact_card_edges: list[dict[str, Any]],
) -> dict[str, Any]:
    repository_relation_counts = Counter(edge["relation"] for edge in repository_edges)
    artifact_relation_counts = Counter(edge["relation"] for edge in artifact_card_edges)
    return {
        "file_signal_record_count": len(file_signal_records),
        "dependency_evidence_count": len(dependency_evidence),
        "repository_dependency_edge_count": len(repository_edges),
        "artifact_card_edge_count": len(artifact_card_edges),
        "repository_edge_relations": dict(sorted(repository_relation_counts.items())),
        "artifact_card_edge_relations": dict(sorted(artifact_relation_counts.items())),
    }


def search_github(query: str, per_page: int, pages: int, sort: str, order: str) -> list[dict[str, Any]]:
    client = build_github_client()
    rows: list[dict[str, Any]] = []
    for page in range(1, pages + 1):
        payload = client.get_json(
            "/search/repositories",
            params={
                "q": query,
                "sort": sort,
                "order": order,
                "per_page": per_page,
                "page": page,
            },
        )
        for item in payload.get("items", []):
            rows.append(
                {
                    "full_name": item["full_name"],
                    "html_url": item["html_url"],
                    "description": item.get("description"),
                    "language": item.get("language"),
                    "topics": item.get("topics", []),
                    "default_branch": item.get("default_branch"),
                    "stargazers_count": item.get("stargazers_count"),
                    "forks_count": item.get("forks_count"),
                    "open_issues_count": item.get("open_issues_count"),
                    "created_at": item.get("created_at"),
                    "updated_at": item.get("updated_at"),
                    "pushed_at": item.get("pushed_at"),
                }
            )
    return rows


def get_default_branch_sha(client: HttpClient, repo: str, branch: str) -> str:
    payload = client.get_json(f"/repos/{repo}/branches/{urllib.parse.quote(branch, safe='')}")
    return payload["commit"]["sha"]


def get_repo_tree(client: HttpClient, repo: str, branch: str) -> list[dict[str, Any]]:
    sha = get_default_branch_sha(client, repo, branch)
    payload = client.get_json(f"/repos/{repo}/git/trees/{sha}", params={"recursive": 1})
    return payload.get("tree", [])


def get_local_repo_tree(repo_root: Path) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    for path in repo_root.rglob("*"):
        if not path.is_file():
            continue
        if ".git" in path.parts:
            continue
        relative_path = path.relative_to(repo_root).as_posix()
        nodes.append({"type": "blob", "path": relative_path})
    return nodes


def get_raw_file_content(repo: str, path: str, branch: str) -> str | None:
    quoted_path = urllib.parse.quote(path, safe="/")
    url = f"{GITHUB_RAW}/{repo}/{urllib.parse.quote(branch, safe='')}/{quoted_path}"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain, */*",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=DEFAULT_HTTP_TIMEOUT_SECONDS) as response:
            payload = response.read()
    except urllib.error.HTTPError:
        return None
    except urllib.error.URLError:
        return None
    return payload.decode("utf-8", errors="replace")


def get_file_content(client: HttpClient, repo: str, path: str, branch: str) -> str | None:
    raw_content = get_raw_file_content(repo, path, branch)
    if raw_content is not None:
        return raw_content
    payload = client.get_json(
        f"/repos/{repo}/contents/{urllib.parse.quote(path, safe='/')}",
        params={"ref": branch},
    )
    if isinstance(payload, list):
        return None
    if payload.get("encoding") != "base64":
        return None
    encoded = payload.get("content", "")
    return base64.b64decode(encoded).decode("utf-8", errors="replace")


def get_local_file_content(repo_root: Path, path: str) -> str | None:
    try:
        return (repo_root / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def detect_local_branch(repo_root: Path) -> str | None:
    git_dir = repo_root / ".git"
    if not git_dir.exists():
        return None
    completed = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return None
    branch = completed.stdout.strip()
    return branch or None


def select_candidate_files(tree: list[dict[str, Any]], max_source_files: int | None) -> list[str]:
    manifest_paths: list[str] = []
    source_paths: list[str] = []
    for node in tree:
        if node.get("type") != "blob":
            continue
        path = node.get("path", "")
        if not path:
            continue
        if path.rsplit("/", 1)[-1] in MANIFEST_FILES or path.startswith(".github/workflows/"):
            manifest_paths.append(path)
        elif looks_interesting(path):
            source_paths.append(path)
    source_paths = sorted(source_paths)
    if max_source_files is not None:
        source_paths = source_paths[:max_source_files]
    return sorted(set(manifest_paths + source_paths))


def enrich_hf_artifacts(
    client: HttpClient,
    artifact_type: str,
    artifact_ids: list[str],
    max_items: int | None,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for artifact_id in maybe_limit(artifact_ids, max_items):
        path = "/models/" if artifact_type == "model" else "/datasets/"
        try:
            payload = client.get_json(f"{path}{urllib.parse.quote(artifact_id, safe='/')}")
        except RuntimeError as exc:
            rows.append({"id": artifact_id, "error": str(exc)})
            continue
        rows.append(
            {
                "id": artifact_id,
                "sha": payload.get("sha"),
                "last_modified": payload.get("lastModified"),
                "downloads": payload.get("downloads"),
                "likes": payload.get("likes"),
                "private": payload.get("private"),
                "tags": payload.get("tags", []),
                "pipeline_tag": payload.get("pipeline_tag"),
                "library_name": payload.get("library_name"),
                "summary": summarize_hf_tags(payload.get("tags", [])),
            }
        )
    return rows


def collect_repo(
    repo: str,
    max_source_files: int,
    max_hf_items: int,
    skip_hf_enrichment: bool,
    firecrawl_backend: str,
    firecrawl_model_cards: bool,
    firecrawl_dataset_cards: bool,
    firecrawl_formats: list[str],
    firecrawl_timeout: int,
    firecrawl_wait_for: int,
) -> dict[str, Any]:
    source_file_limit = normalize_limit(max_source_files)
    hf_item_limit = normalize_limit(max_hf_items)
    gh_client = build_github_client()
    repo_meta = gh_client.get_json(f"/repos/{repo}")
    branch = repo_meta["default_branch"]
    tree = get_repo_tree(gh_client, repo, branch)
    candidate_files = select_candidate_files(tree, max_source_files=source_file_limit)

    scanned_files: list[dict[str, str]] = []
    file_signal_records: list[dict[str, Any]] = []
    dependency_evidence: list[dict[str, Any]] = []
    extracted: list[dict[str, Any]] = []
    for path in candidate_files:
        content = get_file_content(gh_client, repo, path, branch)
        if content is None:
            continue
        kind = "manifest" if path.rsplit("/", 1)[-1] in MANIFEST_FILES else "source"
        if path.startswith(".github/workflows/"):
            kind = "workflow"
        scanned_files.append({"path": path, "kind": kind})
        file_signals = extract_signals(path, content)
        extracted.append(file_signals)
        file_signal_records.append(
            {
                "path": path,
                "kind": kind,
                "signals": file_signals,
            }
        )
        dependency_evidence.extend(build_file_dependency_evidence(repo, path, kind, file_signals))

    merged_signals = merge_signal_dicts(extracted)
    repository_edges = build_repository_dependency_edges(repo, dependency_evidence)

    hf_enrichment = {
        "models": [],
        "datasets": [],
        "model_cards": [],
        "dataset_cards": [],
        "card_summary": {},
    }
    if not skip_hf_enrichment and (merged_signals["model_ids"] or merged_signals["dataset_ids"]):
        hf_client = build_hf_client()
        if merged_signals["model_ids"]:
            hf_enrichment["models"] = enrich_hf_artifacts(
                hf_client,
                artifact_type="model",
                artifact_ids=merged_signals["model_ids"],
                max_items=hf_item_limit,
            )
        if merged_signals["dataset_ids"]:
            hf_enrichment["datasets"] = enrich_hf_artifacts(
                hf_client,
                artifact_type="dataset",
                artifact_ids=merged_signals["dataset_ids"],
                max_items=hf_item_limit,
            )
        if firecrawl_backend != "off" and (firecrawl_model_cards or firecrawl_dataset_cards):
            card_capture = scrape_hf_cards(
                model_ids=merged_signals["model_ids"] if firecrawl_model_cards else [],
                dataset_ids=merged_signals["dataset_ids"] if firecrawl_dataset_cards else [],
                backend=firecrawl_backend,
                formats=firecrawl_formats,
                timeout=firecrawl_timeout,
                wait_for=firecrawl_wait_for,
                max_items=hf_item_limit,
            )
            hf_enrichment["model_cards"] = card_capture["model_cards"]
            hf_enrichment["dataset_cards"] = card_capture["dataset_cards"]
            hf_enrichment["card_summary"] = build_hf_card_summary(
                hf_enrichment["model_cards"],
                hf_enrichment["dataset_cards"],
            )
    artifact_card_edges = build_card_dependency_edges(
        repo_full_name=repo,
        model_cards=hf_enrichment["model_cards"],
        dataset_cards=hf_enrichment["dataset_cards"],
    )

    return {
        "collection_config": {
            "source_file_limit": source_file_limit,
            "hf_item_limit": hf_item_limit,
            "source_scan_mode": "full" if source_file_limit is None else "capped",
            "hf_enrichment_mode": "skipped"
            if skip_hf_enrichment
            else ("full" if hf_item_limit is None else "capped"),
            "skip_hf_enrichment": skip_hf_enrichment,
            "firecrawl_backend": firecrawl_backend,
            "firecrawl_model_cards": firecrawl_model_cards,
            "firecrawl_dataset_cards": firecrawl_dataset_cards,
            "firecrawl_formats": firecrawl_formats,
        },
        "repo": {
            "full_name": repo_meta["full_name"],
            "html_url": repo_meta["html_url"],
            "description": repo_meta.get("description"),
            "default_branch": branch,
            "language": repo_meta.get("language"),
            "topics": repo_meta.get("topics", []),
            "stargazers_count": repo_meta.get("stargazers_count"),
            "forks_count": repo_meta.get("forks_count"),
            "open_issues_count": repo_meta.get("open_issues_count"),
            "created_at": repo_meta.get("created_at"),
            "updated_at": repo_meta.get("updated_at"),
            "pushed_at": repo_meta.get("pushed_at"),
        },
        "files_scanned": scanned_files,
        "file_signals": file_signal_records,
        "signals": merged_signals,
        "hf_enrichment": hf_enrichment,
        "dependency_evidence": dependency_evidence,
        "dependency_edges": {
            "repository_edges": repository_edges,
            "artifact_card_edges": artifact_card_edges,
        },
        "dependency_graph_summary": summarize_dependency_outputs(
            file_signal_records=file_signal_records,
            dependency_evidence=dependency_evidence,
            repository_edges=repository_edges,
            artifact_card_edges=artifact_card_edges,
        ),
    }


def collect_local_repo(
    repo_name: str,
    repo_path: Path,
    max_source_files: int,
    max_hf_items: int,
    skip_hf_enrichment: bool,
    firecrawl_backend: str,
    firecrawl_model_cards: bool,
    firecrawl_dataset_cards: bool,
    firecrawl_formats: list[str],
    firecrawl_timeout: int,
    firecrawl_wait_for: int,
) -> dict[str, Any]:
    source_file_limit = normalize_limit(max_source_files)
    hf_item_limit = normalize_limit(max_hf_items)
    branch = detect_local_branch(repo_path)
    tree = get_local_repo_tree(repo_path)
    candidate_files = select_candidate_files(tree, max_source_files=source_file_limit)

    scanned_files: list[dict[str, str]] = []
    file_signal_records: list[dict[str, Any]] = []
    dependency_evidence: list[dict[str, Any]] = []
    extracted: list[dict[str, Any]] = []
    for path in candidate_files:
        content = get_local_file_content(repo_path, path)
        if content is None:
            continue
        kind = "manifest" if path.rsplit("/", 1)[-1] in MANIFEST_FILES else "source"
        if path.startswith(".github/workflows/"):
            kind = "workflow"
        scanned_files.append({"path": path, "kind": kind})
        file_signals = extract_signals(path, content)
        extracted.append(file_signals)
        file_signal_records.append(
            {
                "path": path,
                "kind": kind,
                "signals": file_signals,
            }
        )
        dependency_evidence.extend(build_file_dependency_evidence(repo_name, path, kind, file_signals))

    merged_signals = merge_signal_dicts(extracted)
    repository_edges = build_repository_dependency_edges(repo_name, dependency_evidence)

    hf_enrichment = {
        "models": [],
        "datasets": [],
        "model_cards": [],
        "dataset_cards": [],
        "card_summary": {},
    }
    if not skip_hf_enrichment and (merged_signals["model_ids"] or merged_signals["dataset_ids"]):
        hf_client = build_hf_client()
        if merged_signals["model_ids"]:
            hf_enrichment["models"] = enrich_hf_artifacts(
                hf_client,
                artifact_type="model",
                artifact_ids=merged_signals["model_ids"],
                max_items=hf_item_limit,
            )
        if merged_signals["dataset_ids"]:
            hf_enrichment["datasets"] = enrich_hf_artifacts(
                hf_client,
                artifact_type="dataset",
                artifact_ids=merged_signals["dataset_ids"],
                max_items=hf_item_limit,
            )
        if firecrawl_backend != "off" and (firecrawl_model_cards or firecrawl_dataset_cards):
            card_capture = scrape_hf_cards(
                model_ids=merged_signals["model_ids"] if firecrawl_model_cards else [],
                dataset_ids=merged_signals["dataset_ids"] if firecrawl_dataset_cards else [],
                backend=firecrawl_backend,
                formats=firecrawl_formats,
                timeout=firecrawl_timeout,
                wait_for=firecrawl_wait_for,
                max_items=hf_item_limit,
            )
            hf_enrichment["model_cards"] = card_capture["model_cards"]
            hf_enrichment["dataset_cards"] = card_capture["dataset_cards"]
            hf_enrichment["card_summary"] = build_hf_card_summary(
                hf_enrichment["model_cards"],
                hf_enrichment["dataset_cards"],
            )
    artifact_card_edges = build_card_dependency_edges(
        repo_full_name=repo_name,
        model_cards=hf_enrichment["model_cards"],
        dataset_cards=hf_enrichment["dataset_cards"],
    )

    return {
        "collection_config": {
            "source_file_limit": source_file_limit,
            "hf_item_limit": hf_item_limit,
            "source_scan_mode": "full" if source_file_limit is None else "capped",
            "hf_enrichment_mode": "skipped"
            if skip_hf_enrichment
            else ("full" if hf_item_limit is None else "capped"),
            "skip_hf_enrichment": skip_hf_enrichment,
            "firecrawl_backend": firecrawl_backend,
            "firecrawl_model_cards": firecrawl_model_cards,
            "firecrawl_dataset_cards": firecrawl_dataset_cards,
            "firecrawl_formats": firecrawl_formats,
            "collection_origin": "local_repo",
        },
        "repo": {
            "full_name": repo_name,
            "html_url": f"https://github.com/{repo_name}" if "/" in repo_name else None,
            "description": None,
            "default_branch": branch,
            "language": None,
            "topics": [],
            "stargazers_count": None,
            "forks_count": None,
            "open_issues_count": None,
            "created_at": None,
            "updated_at": None,
            "pushed_at": None,
            "local_path": str(repo_path),
        },
        "files_scanned": scanned_files,
        "file_signals": file_signal_records,
        "signals": merged_signals,
        "hf_enrichment": hf_enrichment,
        "dependency_evidence": dependency_evidence,
        "dependency_edges": {
            "repository_edges": repository_edges,
            "artifact_card_edges": artifact_card_edges,
        },
        "dependency_graph_summary": summarize_dependency_outputs(
            file_signal_records=file_signal_records,
            dependency_evidence=dependency_evidence,
            repository_edges=repository_edges,
            artifact_card_edges=artifact_card_edges,
        ),
    }


def load_repo_names(path: Path) -> list[str]:
    repos: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            payload = json.loads(line)
            if "full_name" in payload:
                repos.append(payload["full_name"])
        else:
            repos.append(line)
    return repos


def run_firecrawl_cli_json(command: str, args: list[str]) -> dict[str, Any]:
    if not shutil.which("firecrawl"):
        raise RuntimeError("firecrawl CLI is not installed")
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / f"{command}.json"
        cmd = ["firecrawl", command, *args, "-o", str(output_path)]
        if command in {"scrape", "map"}:
            cmd.insert(-2, "--json")
        completed = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            message = completed.stderr.strip() or completed.stdout.strip()
            raise RuntimeError(f"firecrawl {command} failed: {message}")
        if not output_path.exists():
            raise RuntimeError(f"firecrawl {command} did not produce output")
        return json.loads(output_path.read_text(encoding="utf-8"))


def firecrawl_scrape(
    url: str,
    formats: list[str],
    only_main_content: bool,
    timeout: int,
    wait_for: int,
    backend: str,
) -> dict[str, Any]:
    resolved_backend = resolve_firecrawl_backend(backend)
    if resolved_backend == "cli":
        args = [
            "--url",
            url,
            "--format",
            ",".join(formats),
        ]
        if only_main_content:
            args.append("--only-main-content")
        if wait_for > 0:
            args.extend(["--wait-for", str(wait_for)])
        return run_firecrawl_cli_json("scrape", args)
    client = build_firecrawl_client()
    payload = {
        "url": url,
        "formats": formats,
        "onlyMainContent": only_main_content,
        "timeout": timeout,
        "waitFor": wait_for,
    }
    return client.post_json("/scrape", payload)


def firecrawl_map(
    url: str,
    limit: int,
    search: str | None,
    sitemap: str,
    include_subdomains: bool,
    ignore_query_parameters: bool,
    timeout: int | None,
    backend: str,
) -> dict[str, Any]:
    resolved_backend = resolve_firecrawl_backend(backend)
    if resolved_backend == "cli":
        args = ["--url", url, "--limit", str(limit), "--sitemap", sitemap]
        if search:
            args.extend(["--search", search])
        if include_subdomains:
            args.append("--include-subdomains")
        if ignore_query_parameters:
            args.append("--ignore-query-parameters")
        if timeout is not None:
            args.extend(["--timeout", str(timeout)])
        return run_firecrawl_cli_json("map", args)
    client = build_firecrawl_client()
    payload: dict[str, Any] = {
        "url": url,
        "limit": limit,
        "sitemap": sitemap,
        "includeSubdomains": include_subdomains,
        "ignoreQueryParameters": ignore_query_parameters,
    }
    if search:
        payload["search"] = search
    if timeout is not None:
        payload["timeout"] = timeout
    return client.post_json("/map", payload)


def firecrawl_start_crawl(
    url: str,
    limit: int,
    allow_subdomains: bool,
    crawl_entire_domain: bool,
    max_concurrency: int | None,
    delay: float | None,
    formats: list[str],
    ignore_query_parameters: bool,
    timeout: int | None,
    backend: str,
) -> dict[str, Any]:
    resolved_backend = resolve_firecrawl_backend(backend)
    if resolved_backend == "cli":
        args = ["--url", url, "--limit", str(limit)]
        if allow_subdomains:
            args.append("--allow-subdomains")
        if crawl_entire_domain:
            args.append("--crawl-entire-domain")
        if ignore_query_parameters:
            args.append("--ignore-query-parameters")
        if max_concurrency is not None:
            args.extend(["--max-concurrency", str(max_concurrency)])
        if delay is not None:
            args.extend(["--delay", str(int(delay))])
        if timeout is not None:
            args.extend(["--timeout", str(timeout)])
        return run_firecrawl_cli_json("crawl", args)
    client = build_firecrawl_client()
    payload: dict[str, Any] = {
        "url": url,
        "limit": limit,
        "allowSubdomains": allow_subdomains,
        "crawlEntireDomain": crawl_entire_domain,
        "ignoreQueryParameters": ignore_query_parameters,
        "scrapeOptions": {"formats": formats},
    }
    if max_concurrency is not None:
        payload["maxConcurrency"] = max_concurrency
    if delay is not None:
        payload["delay"] = delay
    if timeout is not None:
        payload["timeout"] = timeout
    return client.post_json("/crawl", payload)


def firecrawl_get_crawl(job_id: str, backend: str) -> dict[str, Any]:
    resolved_backend = resolve_firecrawl_backend(backend)
    if resolved_backend == "cli":
        return run_firecrawl_cli_json("crawl", [job_id, "--status"])
    client = build_firecrawl_client()
    return client.get_json(f"/crawl/{job_id}")


def scrape_hf_cards(
    model_ids: list[str],
    dataset_ids: list[str],
    backend: str,
    formats: list[str],
    timeout: int,
    wait_for: int,
    max_items: int | None,
) -> dict[str, list[dict[str, Any]]]:
    captures = {"model_cards": [], "dataset_cards": []}
    for model_id in maybe_limit(model_ids, max_items):
        url = f"https://huggingface.co/{model_id}"
        captures["model_cards"].append(
            {
                "id": model_id,
                "url": url,
                "capture": firecrawl_scrape(
                    url=url,
                    formats=formats,
                    only_main_content=True,
                    timeout=timeout,
                    wait_for=wait_for,
                    backend=backend,
                ),
            }
        )
        captures["model_cards"][-1]["analysis"] = summarize_firecrawl_capture(
            captures["model_cards"][-1]["capture"],
            artifact_type="model",
        )
    for dataset_id in maybe_limit(dataset_ids, max_items):
        url = f"https://huggingface.co/datasets/{dataset_id}"
        captures["dataset_cards"].append(
            {
                "id": dataset_id,
                "url": url,
                "capture": firecrawl_scrape(
                    url=url,
                    formats=formats,
                    only_main_content=True,
                    timeout=timeout,
                    wait_for=wait_for,
                    backend=backend,
                ),
            }
        )
        captures["dataset_cards"][-1]["analysis"] = summarize_firecrawl_capture(
            captures["dataset_cards"][-1]["capture"],
            artifact_type="dataset",
        )
    return captures


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Crawler for the AI supply chain experiment")
    subparsers = parser.add_subparsers(dest="command", required=True)

    search_parser = subparsers.add_parser("search-github", help="Search GitHub repositories")
    search_parser.add_argument("--query", required=True)
    search_parser.add_argument("--per-page", type=int, default=25)
    search_parser.add_argument("--pages", type=int, default=1)
    search_parser.add_argument("--sort", default="stars")
    search_parser.add_argument("--order", default="desc")
    search_parser.add_argument("--output", required=True)

    collect_parser = subparsers.add_parser("collect-repo", help="Collect one repository")
    collect_parser.add_argument("--repo", required=True, help="owner/name")
    collect_parser.add_argument("--output", required=True)
    collect_parser.add_argument("--max-source-files", type=int, default=30, help="Max source files to scan; use 0 for no cap")
    collect_parser.add_argument("--max-hf-items", type=int, default=20, help="Max HF artifacts/cards to enrich; use 0 for no cap")
    collect_parser.add_argument("--full-scan", action="store_true", help="Ignore the source file cap for main-study collection")
    collect_parser.add_argument("--full-hf-enrichment", action="store_true", help="Ignore the HF artifact/card cap for main-study collection")
    collect_parser.add_argument("--skip-hf-enrichment", action="store_true", help="Skip Hugging Face artifact and card enrichment entirely")
    collect_parser.add_argument(
        "--firecrawl-backend",
        choices=["auto", "cli", "api", "off"],
        default="auto",
    )
    collect_parser.add_argument("--firecrawl-model-cards", action="store_true")
    collect_parser.add_argument("--firecrawl-dataset-cards", action="store_true")
    collect_parser.add_argument("--firecrawl-formats", nargs="+", default=["markdown", "links"])
    collect_parser.add_argument("--firecrawl-timeout", type=int, default=30000)
    collect_parser.add_argument("--firecrawl-wait-for", type=int, default=0)

    local_collect_parser = subparsers.add_parser("collect-local-repo", help="Collect one locally cloned repository")
    local_collect_parser.add_argument("--repo-name", required=True, help="owner/name label for the local clone")
    local_collect_parser.add_argument("--repo-path", required=True)
    local_collect_parser.add_argument("--output", required=True)
    local_collect_parser.add_argument("--max-source-files", type=int, default=30, help="Max source files to scan; use 0 for no cap")
    local_collect_parser.add_argument("--max-hf-items", type=int, default=20, help="Max HF artifacts/cards to enrich; use 0 for no cap")
    local_collect_parser.add_argument("--full-scan", action="store_true", help="Ignore the source file cap for local main-study collection")
    local_collect_parser.add_argument("--full-hf-enrichment", action="store_true", help="Ignore the HF artifact/card cap for local main-study collection")
    local_collect_parser.add_argument("--skip-hf-enrichment", action="store_true", help="Skip Hugging Face artifact and card enrichment entirely")
    local_collect_parser.add_argument(
        "--firecrawl-backend",
        choices=["auto", "cli", "api", "off"],
        default="auto",
    )
    local_collect_parser.add_argument("--firecrawl-model-cards", action="store_true")
    local_collect_parser.add_argument("--firecrawl-dataset-cards", action="store_true")
    local_collect_parser.add_argument("--firecrawl-formats", nargs="+", default=["markdown", "links"])
    local_collect_parser.add_argument("--firecrawl-timeout", type=int, default=30000)
    local_collect_parser.add_argument("--firecrawl-wait-for", type=int, default=0)

    batch_parser = subparsers.add_parser("collect-batch", help="Collect multiple repositories")
    batch_parser.add_argument("--repos-file", required=True)
    batch_parser.add_argument("--output-dir", required=True)
    batch_parser.add_argument("--max-source-files", type=int, default=30, help="Max source files to scan per repo; use 0 for no cap")
    batch_parser.add_argument("--max-hf-items", type=int, default=20, help="Max HF artifacts/cards to enrich per repo; use 0 for no cap")
    batch_parser.add_argument("--full-scan", action="store_true", help="Ignore the source file cap for main-study batch collection")
    batch_parser.add_argument("--full-hf-enrichment", action="store_true", help="Ignore the HF artifact/card cap for main-study batch collection")
    batch_parser.add_argument("--skip-hf-enrichment", action="store_true", help="Skip Hugging Face artifact and card enrichment entirely")
    batch_parser.add_argument(
        "--firecrawl-backend",
        choices=["auto", "cli", "api", "off"],
        default="auto",
    )
    batch_parser.add_argument("--firecrawl-model-cards", action="store_true")
    batch_parser.add_argument("--firecrawl-dataset-cards", action="store_true")
    batch_parser.add_argument("--firecrawl-formats", nargs="+", default=["markdown", "links"])
    batch_parser.add_argument("--firecrawl-timeout", type=int, default=30000)
    batch_parser.add_argument("--firecrawl-wait-for", type=int, default=0)
    batch_parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip repositories whose output JSON already exists in --output-dir",
    )
    batch_parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help="Keep collecting other repositories when one repository fails",
    )
    batch_parser.add_argument(
        "--repo-timeout-seconds",
        type=int,
        default=0,
        help="Optional hard timeout for one repository collection; 0 disables it",
    )

    scrape_parser = subparsers.add_parser("firecrawl-scrape", help="Scrape one URL with Firecrawl")
    scrape_parser.add_argument("--url", required=True)
    scrape_parser.add_argument("--output", required=True)
    scrape_parser.add_argument("--formats", nargs="+", default=["markdown"])
    scrape_parser.add_argument("--timeout", type=int, default=30000)
    scrape_parser.add_argument("--wait-for", type=int, default=0)
    scrape_parser.add_argument("--include-full-page", action="store_true")
    scrape_parser.add_argument("--backend", choices=["auto", "cli", "api"], default="auto")

    map_parser = subparsers.add_parser("firecrawl-map", help="Map a site with Firecrawl")
    map_parser.add_argument("--url", required=True)
    map_parser.add_argument("--output", required=True)
    map_parser.add_argument("--limit", type=int, default=100)
    map_parser.add_argument("--search")
    map_parser.add_argument("--sitemap", choices=["include", "skip", "only"], default="include")
    map_parser.add_argument("--include-subdomains", action="store_true")
    map_parser.add_argument("--ignore-query-parameters", action="store_true")
    map_parser.add_argument("--timeout", type=int)
    map_parser.add_argument("--backend", choices=["auto", "cli", "api"], default="auto")

    crawl_parser = subparsers.add_parser("firecrawl-crawl", help="Start a Firecrawl crawl job")
    crawl_parser.add_argument("--url", required=True)
    crawl_parser.add_argument("--output", required=True)
    crawl_parser.add_argument("--limit", type=int, default=100)
    crawl_parser.add_argument("--formats", nargs="+", default=["markdown", "links"])
    crawl_parser.add_argument("--allow-subdomains", action="store_true")
    crawl_parser.add_argument("--crawl-entire-domain", action="store_true")
    crawl_parser.add_argument("--ignore-query-parameters", action="store_true")
    crawl_parser.add_argument("--max-concurrency", type=int)
    crawl_parser.add_argument("--delay", type=float)
    crawl_parser.add_argument("--timeout", type=int)
    crawl_parser.add_argument("--backend", choices=["auto", "cli", "api"], default="auto")

    crawl_status_parser = subparsers.add_parser(
        "firecrawl-crawl-status",
        help="Get Firecrawl crawl job status",
    )
    crawl_status_parser.add_argument("--job-id", required=True)
    crawl_status_parser.add_argument("--output", required=True)
    crawl_status_parser.add_argument("--backend", choices=["auto", "cli", "api"], default="auto")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "search-github":
        rows = search_github(
            query=args.query,
            per_page=args.per_page,
            pages=args.pages,
            sort=args.sort,
            order=args.order,
        )
        write_jsonl(Path(args.output), rows)
        return 0

    if args.command == "collect-repo":
        max_source_files = 0 if args.full_scan else args.max_source_files
        max_hf_items = 0 if args.full_hf_enrichment else args.max_hf_items
        payload = collect_repo(
            repo=args.repo,
            max_source_files=max_source_files,
            max_hf_items=max_hf_items,
            skip_hf_enrichment=args.skip_hf_enrichment,
            firecrawl_backend=args.firecrawl_backend,
            firecrawl_model_cards=args.firecrawl_model_cards,
            firecrawl_dataset_cards=args.firecrawl_dataset_cards,
            firecrawl_formats=args.firecrawl_formats,
            firecrawl_timeout=args.firecrawl_timeout,
            firecrawl_wait_for=args.firecrawl_wait_for,
        )
        write_json(Path(args.output), payload)
        return 0

    if args.command == "collect-batch":
        def timeout_handler(signum: int, frame: Any) -> None:  # noqa: ARG001
            raise TimeoutError("Repository collection timed out")

        max_source_files = 0 if args.full_scan else args.max_source_files
        max_hf_items = 0 if args.full_hf_enrichment else args.max_hf_items
        repo_timeout_seconds = max(0, int(args.repo_timeout_seconds))
        timeout_supported = hasattr(signal, "SIGALRM") and repo_timeout_seconds > 0
        repo_names = load_repo_names(Path(args.repos_file))
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        total = len(repo_names)
        errors: list[dict[str, str]] = []
        for index, repo in enumerate(repo_names, start=1):
            safe_name = repo.replace("/", "__")
            output_path = output_dir / f"{safe_name}.json"
            if args.skip_existing and output_path.exists():
                print(f"[{index}/{total}] SKIP {repo} (existing)")
                continue
            print(f"[{index}/{total}] COLLECT {repo}")
            previous_handler: Any = None
            try:
                if timeout_supported:
                    previous_handler = signal.getsignal(signal.SIGALRM)
                    signal.signal(signal.SIGALRM, timeout_handler)
                    signal.alarm(repo_timeout_seconds)
                payload = collect_repo(
                    repo=repo,
                    max_source_files=max_source_files,
                    max_hf_items=max_hf_items,
                    skip_hf_enrichment=args.skip_hf_enrichment,
                    firecrawl_backend=args.firecrawl_backend,
                    firecrawl_model_cards=args.firecrawl_model_cards,
                    firecrawl_dataset_cards=args.firecrawl_dataset_cards,
                    firecrawl_formats=args.firecrawl_formats,
                    firecrawl_timeout=args.firecrawl_timeout,
                    firecrawl_wait_for=args.firecrawl_wait_for,
                )
            except Exception as exc:  # noqa: BLE001 - batch collection should optionally continue.
                print(f"[{index}/{total}] ERROR {repo}: {exc}")
                errors.append({"repo": repo, "error": str(exc)})
                if not args.continue_on_error:
                    raise
                continue
            finally:
                if timeout_supported:
                    signal.alarm(0)
                    if previous_handler is not None:
                        signal.signal(signal.SIGALRM, previous_handler)
            write_json(output_path, payload)
            print(f"[{index}/{total}] DONE {repo}")
        if errors:
            write_json(output_dir / "_batch_errors.json", {"errors": errors, "error_count": len(errors)})
        return 0

    if args.command == "collect-local-repo":
        max_source_files = 0 if args.full_scan else args.max_source_files
        max_hf_items = 0 if args.full_hf_enrichment else args.max_hf_items
        payload = collect_local_repo(
            repo_name=args.repo_name,
            repo_path=Path(args.repo_path),
            max_source_files=max_source_files,
            max_hf_items=max_hf_items,
            skip_hf_enrichment=args.skip_hf_enrichment,
            firecrawl_backend=args.firecrawl_backend,
            firecrawl_model_cards=args.firecrawl_model_cards,
            firecrawl_dataset_cards=args.firecrawl_dataset_cards,
            firecrawl_formats=args.firecrawl_formats,
            firecrawl_timeout=args.firecrawl_timeout,
            firecrawl_wait_for=args.firecrawl_wait_for,
        )
        write_json(Path(args.output), payload)
        return 0

    if args.command == "firecrawl-scrape":
        payload = firecrawl_scrape(
            url=args.url,
            formats=args.formats,
            only_main_content=not args.include_full_page,
            timeout=args.timeout,
            wait_for=args.wait_for,
            backend=args.backend,
        )
        artifact_type = infer_hf_artifact_type_from_url(args.url)
        if artifact_type is not None:
            payload = {
                "url": args.url,
                "capture": payload,
                "analysis": summarize_firecrawl_capture(payload, artifact_type=artifact_type),
            }
        write_json(Path(args.output), payload)
        return 0

    if args.command == "firecrawl-map":
        payload = firecrawl_map(
            url=args.url,
            limit=args.limit,
            search=args.search,
            sitemap=args.sitemap,
            include_subdomains=args.include_subdomains,
            ignore_query_parameters=args.ignore_query_parameters,
            timeout=args.timeout,
            backend=args.backend,
        )
        write_json(Path(args.output), payload)
        return 0

    if args.command == "firecrawl-crawl":
        payload = firecrawl_start_crawl(
            url=args.url,
            limit=args.limit,
            allow_subdomains=args.allow_subdomains,
            crawl_entire_domain=args.crawl_entire_domain,
            max_concurrency=args.max_concurrency,
            delay=args.delay,
            formats=args.formats,
            ignore_query_parameters=args.ignore_query_parameters,
            timeout=args.timeout,
            backend=args.backend,
        )
        write_json(Path(args.output), payload)
        return 0

    if args.command == "firecrawl-crawl-status":
        payload = firecrawl_get_crawl(args.job_id, backend=args.backend)
        write_json(Path(args.output), payload)
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
