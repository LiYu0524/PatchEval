#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set


def read_cve_list(path: Path) -> List[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]


def flatten_successful_cves(summary: Dict[str, Any], section: str) -> Set[str]:
    successful = summary.get(section, {}).get("successful_cves", {})
    cves: Set[str] = set()
    if isinstance(successful, dict):
        for values in successful.values():
            if isinstance(values, list):
                cves.update(str(item) for item in values)
    elif isinstance(successful, list):
        cves.update(str(item) for item in successful)
    return cves


def load_summary(eval_dir: Path) -> Dict[str, Any]:
    summary_path = eval_dir / "summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(f"summary.json not found under {eval_dir}")
    return json.loads(summary_path.read_text(encoding="utf-8"))


def count_artifacts(path: Path, glob: str) -> int:
    if not path.exists():
        return 0
    return sum(1 for item in path.glob(glob) if item.is_file())


def summarize_subset(
    name: str,
    cves: Iterable[str],
    strict_success: Set[str],
    poc_success: Set[str],
    strict_success_by_language: Dict[str, Set[str]] | None = None,
    poc_success_by_language: Dict[str, Set[str]] | None = None,
) -> Dict[str, Any]:
    items = list(cves)
    total = len(items)
    item_set = set(items)
    strict = sorted(item_set.intersection(strict_success))
    poc = sorted(item_set.intersection(poc_success))
    strict_success_by_language = strict_success_by_language or {}
    poc_success_by_language = poc_success_by_language or {}
    return {
        "name": name,
        "total": total,
        "strict_success": len(strict),
        "strict_pass_rate": f"{(len(strict) / total * 100):.2f}%" if total else "0.00%",
        "poc_only_success": len(poc),
        "poc_only_pass_rate": f"{(len(poc) / total * 100):.2f}%" if total else "0.00%",
        "strict_success_by_language": {
            language: len(item_set.intersection(strict_success_by_language.get(language, set())))
            for language in ["Go", "Python", "JavaScript"]
        },
        "poc_only_success_by_language": {
            language: len(item_set.intersection(poc_success_by_language.get(language, set())))
            for language in ["Go", "Python", "JavaScript"]
        },
        "strict_successful_cves": strict,
        "poc_only_successful_cves": poc,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Phase 2.5 In-Agent Planning Evaluation Summary",
        "",
        f"- Evaluation dir: `{report['evaluation_dir']}`",
        f"- Repair output dir: `{report.get('repair_output_dir') or ''}`",
        f"- Postprocess output dir: `{report.get('postprocess_output_dir') or ''}`",
        "",
        "| subset | total | strict success | strict rate | PoC-only success | PoC-only rate | strict Go | strict Python | strict JavaScript | PoC Go | PoC Python | PoC JavaScript |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in report["subsets"]:
        strict_lang = item.get("strict_success_by_language", {})
        poc_lang = item.get("poc_only_success_by_language", {})
        lines.append(
            f"| {item['name']} | {item['total']} | {item['strict_success']} | {item['strict_pass_rate']} "
            f"| {item['poc_only_success']} | {item['poc_only_pass_rate']} "
            f"| {strict_lang.get('Go', 0)} | {strict_lang.get('Python', 0)} | {strict_lang.get('JavaScript', 0)} "
            f"| {poc_lang.get('Go', 0)} | {poc_lang.get('Python', 0)} | {poc_lang.get('JavaScript', 0)} |"
        )
    if report.get("artifacts"):
        lines.extend(["", "## Artifacts"])
        for key, value in report["artifacts"].items():
            lines.append(f"- {key}: {value}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize Phase 2.5 in-agent planning evaluation results.")
    parser.add_argument("--eval-dir", required=True, type=Path)
    parser.add_argument("--subset", action="append", default=[], help="NAME=PATH manifest subset, may be repeated")
    parser.add_argument("--repair-output-dir", type=Path, default=None)
    parser.add_argument("--postprocess-output-dir", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--output-md", type=Path, default=None)
    args = parser.parse_args()

    summary = load_summary(args.eval_dir)
    strict_success = flatten_successful_cves(summary, "strict_evaluation")
    poc_success = flatten_successful_cves(summary, "poc_only_evaluation")
    strict_success_by_language = {
        language: set(cves)
        for language, cves in summary.get("strict_evaluation", {}).get("successful_cves", {}).items()
        if isinstance(cves, list)
    }
    poc_success_by_language = {
        language: set(cves)
        for language, cves in summary.get("poc_only_evaluation", {}).get("successful_cves", {}).items()
        if isinstance(cves, list)
    }

    subsets = []
    if args.subset:
        for spec in args.subset:
            if "=" not in spec:
                raise ValueError(f"--subset must be NAME=PATH, got {spec!r}")
            name, raw_path = spec.split("=", 1)
            subsets.append(
                summarize_subset(
                    name,
                    read_cve_list(Path(raw_path)),
                    strict_success,
                    poc_success,
                    strict_success_by_language,
                    poc_success_by_language,
                )
            )
    else:
        strict = summary.get("strict_evaluation", {})
        poc = summary.get("poc_only_evaluation", {})
        total = int(strict.get("total_cases") or poc.get("total_cases") or 0)
        subsets.append(
            {
                "name": "all",
                "total": total,
                "strict_success": int(strict.get("total_success") or len(strict_success)),
                "strict_pass_rate": strict.get("pass_rate") or (f"{(len(strict_success) / total * 100):.2f}%" if total else "0.00%"),
                "poc_only_success": int(poc.get("total_success") or len(poc_success)),
                "poc_only_pass_rate": poc.get("pass_rate") or (f"{(len(poc_success) / total * 100):.2f}%" if total else "0.00%"),
                "strict_successful_cves": sorted(strict_success),
                "poc_only_successful_cves": sorted(poc_success),
            }
        )

    artifacts: Dict[str, int] = {}
    if args.repair_output_dir:
        artifacts["repair_plans"] = count_artifacts(args.repair_output_dir / "repair_plans", "*.json")
        artifacts["candidate_patches"] = count_artifacts(args.repair_output_dir / "candidate_patches", "*.patch")
        artifacts["process_logs"] = count_artifacts(args.repair_output_dir / "process_logs", "*.process.json")
    if args.postprocess_output_dir:
        artifacts["postprocess_patches"] = count_artifacts(args.postprocess_output_dir / "patches", "*.patch")
        artifacts["postprocess_logs"] = count_artifacts(args.postprocess_output_dir / "process_logs", "*.json")

    report = {
        "evaluation_dir": str(args.eval_dir),
        "repair_output_dir": str(args.repair_output_dir) if args.repair_output_dir else "",
        "postprocess_output_dir": str(args.postprocess_output_dir) if args.postprocess_output_dir else "",
        "subsets": subsets,
        "artifacts": artifacts,
    }

    rendered = render_markdown(report)
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.output_md:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
