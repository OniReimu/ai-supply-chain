#!/usr/bin/env python3
"""Project the full study data onto the fields consumed by reanalysis.

This optional preparation step requires the complete original data tree, including
raw crawler records and tool outputs; it cannot run on the release data alone.
Normal reproduction uses the included data/reanalysis_inputs files (README §5).
No statistics, detections, or numerical values are synthesized here. Missing
fields and absent tool outputs remain missing. Input order is preserved.
"""
import argparse
import json
from pathlib import Path

CLASSES = ("packages", "models", "datasets", "services", "runtime", "workflows", "cards")
METRIC_FIELDS = ("full_name",) + tuple("uses_" + c for c in CLASSES)
CONFIG_FIELDS = ("source_file_limit", "hf_item_limit", "hf_enrichment_mode")
MAX_BYTES = 20_000_000


def project(row: dict, fields: tuple) -> dict:
    return {key: row[key] for key in fields if key in row}


def read_rows(path: Path) -> list:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def components(rows: list) -> list:
    out = []
    for row in rows or []:
        item = project(row, ("name", "purl", "bom-ref", "group", "type"))
        if "components" in row:
            item["components"] = components(row["components"])
        out.append(item)
    return out


def tool_fields(tool: str, row: dict) -> dict:
    if tool == "cdxgen":
        return {"components": components(row.get("components")),
                "services": [project(s, ("name",)) for s in row.get("services") or []]}
    if tool == "trivy":
        results = []
        for result in row.get("Results") or []:
            item = project(result, ("Type",))
            packages = []
            for package in result.get("Packages") or []:
                p = project(package, ("Name", "ID"))
                if "Identifier" in package:
                    p["Identifier"] = project(package["Identifier"] or {}, ("PURL",))
                packages.append(p)
            item["Packages"] = packages
            results.append(item)
        return {"Results": results}
    if tool == "syft":
        # The analysis consumes dictionary keys, not the unused type counts.
        return {key: list(row.get(key, {}))
                for key in ("artifact_type_counts", "metadata_type_counts")}
    return project(row, ("status",))


def build(source: Path) -> dict:
    outputs = {}
    configs = []
    groups = {"tier_a": "tier_a/raw_repos_top2000_full_exact",
              "tier_b": "tier_b/raw_repos_round12_full"}
    groups.update({sub: f"non_ai_control/{sub}/raw_repos"
                   for sub in ("manual30", "expansion70", "coarse")})
    for group, relative in groups.items():
        directory = source / relative
        if not directory.is_dir():
            raise FileNotFoundError(directory)
        for path in sorted(directory.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            config = raw.get("collection_config")
            row = {"group": group, "collection_config":
                   None if config is None else project(config, CONFIG_FIELDS)}
            if group == "tier_b":
                row["slug"] = path.stem
            configs.append(row)
    outputs["collection_configs.jsonl"] = configs
    outputs["tier_a_metrics.jsonl"] = [project(r, METRIC_FIELDS) for r in read_rows(
        source / "tier_a/derived_top2000_full_exact/repo_metrics.jsonl")]
    control = []
    for sub in ("manual30", "expansion70", "coarse"):
        for row in read_rows(source / f"non_ai_control/{sub}/derived/repo_metrics.jsonl"):
            fields = METRIC_FIELDS + ("collection_source_scan_mode", "collection_hf_enrichment_mode")
            if sub == "coarse":
                fields += ("stargazers_count",)
            control.append({"group": sub, **project(row, fields)})
    outputs["control_metrics.jsonl"] = control
    caps = []
    for mode in ("cap12", "cap25", "cap50", "cap100", "nocap"):
        for row in read_rows(source / f"caps_sensitivity/{mode}/derived/repo_metrics.jsonl"):
            caps.append({"mode": mode, **project(row, METRIC_FIELDS + (
                "package_only_vs_artifact_aware_delta",))})
    outputs["caps_metrics.jsonl"] = caps
    tool_root = source / "tool_baseline_typed100"
    names = [r["full_name"] for r in read_rows(tool_root / "ground_truth.jsonl")]
    tool_rows = []
    for tool in ("cdxgen", "trivy"):
        for name in names:
            path = tool_root / f"{tool}_json" / (name.replace("/", "__") + ".json")
            if path.exists():
                raw = json.loads(path.read_text(encoding="utf-8"))
                tool_rows.append({"tool": tool, "full_name": name, "output": tool_fields(tool, raw)})
    for tool in ("syft", "pip_audit"):
        for row in read_rows(tool_root / f"{tool}_results.jsonl"):
            if row["full_name"] in names:
                tool_rows.append({"tool": tool, "full_name": row["full_name"],
                                  "output": tool_fields(tool, row)})
    outputs["tool_identity_fields.jsonl"] = tool_rows
    ecosystem = source / "h3_card_code_divergence/ecosystem_wide"
    outputs["ecosystem_rows.jsonl"] = [project(r, (
        "full_name", "type", "total_pairs", "divergent_pairs", "card_artifacts",
        "code_artifacts", "both", "card_only", "code_only"))
        for r in read_rows(ecosystem / "tier_b_1000_auto.jsonl")]
    summary = json.loads((ecosystem / "summary.json").read_text(encoding="utf-8"))
    outputs["ecosystem_summary.jsonl"] = [project(summary, ("total_pairs", "overall"))]
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-data", type=Path, required=True,
                        help="Complete original data directory (not the release data directory).")
    parser.add_argument("--output-dir", type=Path,
                        default=Path(__file__).resolve().parents[1] / "data/reanalysis_inputs")
    args = parser.parse_args()
    outputs = build(args.source_data)
    encoded = {name: "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
                             for row in rows).encode("utf-8") for name, rows in outputs.items()}
    extra = sum(p.stat().st_size for p in args.output_dir.rglob("*")
                if p.is_file() and p.relative_to(args.output_dir).as_posix() not in encoded)
    total = sum(map(len, encoded.values())) + extra
    for name, data in encoded.items():
        print(f"{name}: {len(data):,} bytes")
    print(f"Total including other output-directory files: {total:,} bytes")
    if total > MAX_BYTES:
        raise SystemExit("Input size exceeds 20 MB; no files written. See per-file sizes above.")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, data in encoded.items():
        (args.output_dir / name).write_bytes(data)


if __name__ == "__main__":
    main()
