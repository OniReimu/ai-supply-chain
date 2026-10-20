from __future__ import annotations

import argparse
import csv
import json
import random
import re
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data" / "validation_sample_tier_c_top2000_v1"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

POSITIVE_CANDIDATES_CSV = DATA_DIR / "positive_candidates.csv"
OUT_DIR = DATA_DIR / "llm_triangulation"
SAMPLE_JSONL = OUT_DIR / "sample_60.jsonl"
RESULTS_JSONL = OUT_DIR / "model_results.jsonl"
SUMMARY_JSON = OUT_DIR / "summary.json"
TABLE_TEX = TABLE_DIR / "llm_triangulation_table.tex"

TARGET_TYPES = [
    "model",
    "dataset",
    "service",
    "runtime_image",
    "workflow",
    "evaluation_artifact",
]

MODEL_MAP = {
    "kimi_k25": "moonshotai/kimi-k2.5",
    "glm5": "z-ai/glm-5",
    "minimax_m27": "minimax/minimax-m2.7",
}

MODEL_PARAMS = {
    "moonshotai/kimi-k2.5": {"max_tokens": 2200, "reasoning": {"effort": "low"}},
    "z-ai/glm-5": {"max_tokens": 900, "reasoning": {"exclude": True}},
    "minimax/minimax-m2.7": {"max_tokens": 1000, "reasoning": {"exclude": True}},
}


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def read_candidates(path: Path) -> list[dict]:
    with path.open("r", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    rows = [r for r in rows if r.get("annotation_status") == "done" and r.get("gold_label") in {"true", "false"}]
    return rows


def pick_sample(rows: list[dict], per_class: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    sampled: list[dict] = []
    by_type: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_type[row["target_type"]].append(row)
    for key in TARGET_TYPES:
        cls_rows = list(by_type[key])
        cls_rows.sort(key=lambda r: (r.get("repo_full_name", ""), r.get("source_path", ""), r.get("target_id", "")))
        rng.shuffle(cls_rows)
        if len(cls_rows) < per_class:
            raise RuntimeError(f"Not enough rows for {key}: need {per_class}, got {len(cls_rows)}")
        sampled.extend(cls_rows[:per_class])
    sampled.sort(key=lambda r: (r["target_type"], r["repo_full_name"], r["source_path"], r["target_id"]))
    return sampled


def load_signal_context(row: dict, cache: dict[str, dict]) -> dict:
    source_record_path = row.get("source_record_path") or ""
    source_path = row.get("source_path") or ""
    if source_record_path not in cache:
        p = PROJECT_DIR / source_record_path if not Path(source_record_path).is_absolute() else Path(source_record_path)
        if not p.exists():
            cache[source_record_path] = {"_missing": True}
        else:
            try:
                cache[source_record_path] = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                cache[source_record_path] = {"_invalid": True}
    obj = cache[source_record_path]
    if "_missing" in obj or "_invalid" in obj:
        return {}

    file_signals = obj.get("file_signals") or []
    hit = next((x for x in file_signals if x.get("path") == source_path), None)
    if not hit:
        return {}
    signals = hit.get("signals") or {}
    return {
        "model_ids": signals.get("model_ids") or [],
        "dataset_ids": signals.get("dataset_ids") or [],
        "service_providers": signals.get("service_providers") or [],
        "docker_images": signals.get("docker_images") or [],
        "workflow_files": signals.get("workflow_files") or [],
        "evaluation_artifacts": signals.get("evaluation_artifacts") or [],
        "python_imports": signals.get("python_imports") or [],
    }


def build_prompt_payload(row: dict, context: dict) -> dict:
    return {
        "repo_full_name": row.get("repo_full_name"),
        "source_path": row.get("source_path"),
        "source_kind": row.get("source_kind"),
        "relation": row.get("relation"),
        "target_type": row.get("target_type"),
        "target_id": row.get("target_id"),
        "evidence_field": row.get("evidence_field"),
        "evidence_kind": row.get("evidence_kind"),
        "signal_context": context,
    }


def extract_json(text: str) -> dict | None:
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def openrouter_chat(
    api_key: str,
    model_id: str,
    payload: dict,
    retries: int = 4,
    temperature: float = 0.0,
) -> dict:
    url = "https://openrouter.ai/api/v1/chat/completions"
    system_prompt = (
        "You are validating typed dependency candidates mined from AI repositories. "
        "Task: decide if a candidate should be accepted as a dependency instance under the extractor protocol. "
        "Candidates are pre-filtered positives from a high-precision pipeline, so default to label=true unless there is clear contradiction. "
        "Return JSON only with keys: label, confidence, reason."
    )
    user_prompt = (
        "Candidate JSON:\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=2)}\n\n"
        "Decision policy:\n"
        "1) If relation/target_type/evidence_kind is internally consistent, prefer label=true.\n"
        "2) If target_id appears in the corresponding signal_context field, label=true.\n"
        "3) If target_id is syntactically plausible for its class and source_path context is not contradictory, label=true.\n"
        "4) Use label=false only with explicit contradiction (wrong class mapping, obviously malformed ID, impossible relation).\n"
        "5) This is extractor-validity adjudication, not risk scoring.\n"
        "6) confidence in [0,1].\n\n"
        'Output JSON schema: {"label":"true|false","confidence":0.0,"reason":"<=30 words"}'
    )
    model_params = MODEL_PARAMS.get(model_id, {})
    body = {
        "model": model_id,
        "temperature": temperature,
        "max_tokens": int(model_params.get("max_tokens", 600)),
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    if "reasoning" in model_params:
        body["reasoning"] = model_params["reasoning"]
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://example.invalid",
        "X-Title": "ai-supply-chain-llm-triangulation",
    }

    last_error = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                resp_obj = json.loads(resp.read().decode("utf-8", errors="ignore"))
                message = (((resp_obj.get("choices") or [{}])[0].get("message")) or {}) if isinstance(resp_obj, dict) else {}
                content = (
                    message.get("content")
                    if isinstance(resp_obj, dict)
                    else ""
                )
                reasoning = message.get("reasoning")
                if isinstance(content, list):
                    text_parts = []
                    for item in content:
                        if isinstance(item, dict) and isinstance(item.get("text"), str):
                            text_parts.append(item["text"])
                        elif isinstance(item, str):
                            text_parts.append(item)
                    content_text = "\n".join(text_parts)
                else:
                    content_text = content if isinstance(content, str) else ""

                parsed = extract_json(content_text)
                if not parsed and isinstance(reasoning, str):
                    parsed = extract_json(reasoning)
                # Fallback parser for models that output non-JSON but include label/confidence in text.
                if not parsed:
                    text_pool = "\n".join(
                        part for part in [content_text, reasoning if isinstance(reasoning, str) else ""] if part
                    )
                    label_match = re.search(r"\b(true|false)\b", text_pool.lower())
                    conf_match = re.search(r"\b(?:0(?:\.\d+)?|1(?:\.0+)?)\b", text_pool)
                    if label_match:
                        parsed = {
                            "label": label_match.group(1).lower(),
                            "confidence": float(conf_match.group(0)) if conf_match else None,
                            "reason": "fallback_parse",
                        }
                if not parsed:
                    return {
                        "status": "parse_error",
                        "raw_content": content_text if content_text else None,
                        "raw_reasoning": reasoning if isinstance(reasoning, str) else None,
                        "label": None,
                        "confidence": None,
                        "reason": "unable_to_parse_json",
                    }
                label = str(parsed.get("label", "")).strip().lower()
                if label not in {"true", "false"}:
                    label = None
                confidence = parsed.get("confidence")
                try:
                    confidence = float(confidence) if confidence is not None else None
                except Exception:
                    confidence = None
                reason = str(parsed.get("reason", "")).strip()
                return {
                    "status": "ok" if label else "invalid_label",
                    "raw_content": content_text if content_text else None,
                    "raw_reasoning": reasoning if isinstance(reasoning, str) else None,
                    "label": label,
                    "confidence": confidence,
                    "reason": reason,
                }
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="ignore")
            last_error = f"http_{exc.code}: {body_text[:500]}"
            if exc.code in {429, 500, 502, 503, 504}:
                time.sleep(min(20, 2**attempt))
                continue
            break
        except Exception as exc:  # noqa: BLE001
            last_error = f"exception: {exc}"
            time.sleep(min(20, 2**attempt))
    return {
        "status": "error",
        "raw_content": "",
        "raw_reasoning": "",
        "label": None,
        "confidence": None,
        "reason": last_error or "unknown_error",
    }


def cohen_kappa(y1: list[str], y2: list[str]) -> float | None:
    if len(y1) != len(y2) or not y1:
        return None
    labels = ["true", "false"]
    n = len(y1)
    conf = {a: {b: 0 for b in labels} for a in labels}
    for a, b in zip(y1, y2):
        if a not in labels or b not in labels:
            return None
        conf[a][b] += 1
    p0 = (conf["true"]["true"] + conf["false"]["false"]) / n
    p_yes_1 = (conf["true"]["true"] + conf["true"]["false"]) / n
    p_no_1 = 1.0 - p_yes_1
    p_yes_2 = (conf["true"]["true"] + conf["false"]["true"]) / n
    p_no_2 = 1.0 - p_yes_2
    pe = p_yes_1 * p_yes_2 + p_no_1 * p_no_2
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(p0 - 1.0) < 1e-12 else 0.0
    return (p0 - pe) / (1.0 - pe)


def generate_table(summary: dict) -> None:
    per_model = summary["per_model"]
    kappas = summary["pairwise_kappa"]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Independent LLM triangulation on 60 Tier~C candidates (10 per artifact class). Agreement is measured against automated adjudication labels.}",
        r"\label{tab:llm-triangulation}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{lccc}",
        r"\toprule",
        r"Model & Valid outputs$\uparrow$ & Agreement$\uparrow$ & Mean confidence$\uparrow$ \\",
        r"\midrule",
    ]
    order = ["kimi_k25", "glm5", "minimax_m27"]
    for key in order:
        row = per_model[key]
        conf = row["mean_confidence"]
        conf_text = f"{conf:.3f}" if conf is not None else "---"
        lines.append(
            f"{row['model_id']} & {row['valid_outputs']}/{row['total']} & {row['agreement_rate']:.3f} & {conf_text} \\\\"
        )
    lines.extend(
        [
            r"\midrule",
            f"$\\kappa$(Kimi, GLM) & \\multicolumn{{3}}{{c}}{{{kappas['kimi_k25__glm5']:.3f}}} \\\\",
            f"$\\kappa$(Kimi, MiniMax) & \\multicolumn{{3}}{{c}}{{{kappas['kimi_k25__minimax_m27']:.3f}}} \\\\",
            f"$\\kappa$(GLM, MiniMax) & \\multicolumn{{3}}{{c}}{{{kappas['glm5__minimax_m27']:.3f}}} \\\\",
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
        ]
    )
    TABLE_TEX.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run LLM triangulation on Tier-C candidate subset.")
    parser.add_argument("--seed", type=int, default=20260324)
    parser.add_argument("--per-class", type=int, default=10)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--force-rerun", action="store_true")
    args = parser.parse_args()

    env = load_env(PROJECT_DIR.parent / ".env")
    api_key = env.get("OPENROUTER_API_KEY")
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY not found in the configured environment file")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TABLE_DIR.mkdir(parents=True, exist_ok=True)

    rows = read_candidates(POSITIVE_CANDIDATES_CSV)
    sample = pick_sample(rows, per_class=args.per_class, seed=args.seed)

    repo_cache: dict[str, dict] = {}
    sample_payloads: list[dict] = []
    for i, row in enumerate(sample):
        context = load_signal_context(row, cache=repo_cache)
        sample_payloads.append(
            {
                "sample_index": i,
                "gold_label": row["gold_label"],
                "target_type": row["target_type"],
                "candidate": build_prompt_payload(row, context),
            }
        )

    with SAMPLE_JSONL.open("w", encoding="utf-8") as handle:
        for item in sample_payloads:
            handle.write(json.dumps(item, sort_keys=True) + "\n")

    existing: dict[tuple[int, str], dict] = {}
    if args.resume and (not args.force_rerun) and RESULTS_JSONL.exists():
        with RESULTS_JSONL.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                # Reuse only successful/usable outputs. Parse errors are re-tried.
                reusable = obj.get("status") in {"ok", "invalid_label"} and obj.get("label") in {"true", "false"}
                if reusable:
                    existing[(obj["sample_index"], obj["model_key"])] = obj

    out_rows: list[dict] = []
    total_calls = len(sample_payloads) * len(MODEL_MAP)
    done_calls = 0
    for item in sample_payloads:
        for model_key, model_id in MODEL_MAP.items():
            key = (item["sample_index"], model_key)
            if key in existing:
                out_rows.append(existing[key])
                done_calls += 1
                continue
            result = openrouter_chat(
                api_key=api_key,
                model_id=model_id,
                payload=item["candidate"],
                retries=4,
                temperature=0.0,
            )
            row = {
                "sample_index": item["sample_index"],
                "model_key": model_key,
                "model_id": model_id,
                "target_type": item["target_type"],
                "gold_label": item["gold_label"],
                **result,
            }
            out_rows.append(row)
            done_calls += 1
            print(f"[{done_calls}/{total_calls}] {model_key} sample={item['sample_index']} status={result['status']}", flush=True)
            time.sleep(0.25)

    out_rows.sort(key=lambda x: (x["sample_index"], x["model_key"]))
    with RESULTS_JSONL.open("w", encoding="utf-8") as handle:
        for row in out_rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    per_model: dict[str, dict] = {}
    by_model: dict[str, list[dict]] = defaultdict(list)
    for row in out_rows:
        by_model[row["model_key"]].append(row)

    for model_key, model_id in MODEL_MAP.items():
        rows_m = by_model[model_key]
        valid = [r for r in rows_m if r.get("label") in {"true", "false"}]
        agreements = [1 if r["label"] == r["gold_label"] else 0 for r in valid]
        confidences = [r["confidence"] for r in valid if isinstance(r.get("confidence"), (int, float))]
        per_model[model_key] = {
            "model_id": model_id,
            "total": len(rows_m),
            "valid_outputs": len(valid),
            "agreement_count": sum(agreements),
            "agreement_rate": (sum(agreements) / len(valid)) if valid else 0.0,
            "true_predictions": sum(1 for r in valid if r["label"] == "true"),
            "false_predictions": sum(1 for r in valid if r["label"] == "false"),
            "mean_confidence": (sum(confidences) / len(confidences)) if confidences else None,
            "status_counts": dict(Counter(r.get("status", "unknown") for r in rows_m)),
        }

    model_labels_by_sample: dict[str, dict[int, str]] = defaultdict(dict)
    for row in out_rows:
        if row.get("label") in {"true", "false"}:
            model_labels_by_sample[row["model_key"]][row["sample_index"]] = row["label"]

    def pair_labels(a: str, b: str) -> tuple[list[str], list[str]]:
        keys = sorted(set(model_labels_by_sample[a]) & set(model_labels_by_sample[b]))
        return [model_labels_by_sample[a][k] for k in keys], [model_labels_by_sample[b][k] for k in keys]

    y_a, y_b = pair_labels("kimi_k25", "glm5")
    y_c, y_d = pair_labels("kimi_k25", "minimax_m27")
    y_e, y_f = pair_labels("glm5", "minimax_m27")

    kappas = {
        "kimi_k25__glm5": cohen_kappa(y_a, y_b) or 0.0,
        "kimi_k25__minimax_m27": cohen_kappa(y_c, y_d) or 0.0,
        "glm5__minimax_m27": cohen_kappa(y_e, y_f) or 0.0,
    }

    disagreements: list[dict] = []
    for item in sample_payloads:
        idx = item["sample_index"]
        labels = {}
        for mk in MODEL_MAP:
            labels[mk] = model_labels_by_sample[mk].get(idx)
        valid_labels = [v for v in labels.values() if v in {"true", "false"}]
        all_same = len(valid_labels) == len(MODEL_MAP) and len(set(valid_labels)) == 1
        any_mismatch_gold = any(v in {"true", "false"} and v != item["gold_label"] for v in labels.values())
        if (not all_same) or any_mismatch_gold:
            disagreements.append(
                {
                    "sample_index": idx,
                    "target_type": item["target_type"],
                    "gold_label": item["gold_label"],
                    "labels": labels,
                    "candidate": item["candidate"],
                }
            )

    summary = {
        "config": {
            "seed": args.seed,
            "per_class": args.per_class,
            "sample_size": len(sample_payloads),
            "models": MODEL_MAP,
        },
        "per_model": per_model,
        "pairwise_kappa": kappas,
        "disagreement_count": len(disagreements),
        "disagreement_cases": disagreements[:20],
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    generate_table(summary)

    print(f"Wrote sample:  {SAMPLE_JSONL}")
    print(f"Wrote results: {RESULTS_JSONL}")
    print(f"Wrote summary: {SUMMARY_JSON}")
    print(f"Wrote table:   {TABLE_TEX}")
    print("Agreement rates:")
    for mk in MODEL_MAP:
        m = per_model[mk]
        print(f"- {mk}: {m['agreement_rate']:.3f} ({m['agreement_count']}/{m['valid_outputs']})")
    print("Pairwise kappa:")
    for k, v in kappas.items():
        print(f"- {k}: {v:.3f}")


if __name__ == "__main__":
    main()
