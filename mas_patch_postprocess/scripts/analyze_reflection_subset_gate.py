#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def read_cves(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def successful_cves(summary: dict[str, Any], section: str) -> set[str]:
    raw = summary.get(section, {}).get("successful_cves", [])
    if isinstance(raw, dict):
        result: set[str] = set()
        for values in raw.values():
            if isinstance(values, list):
                result.update(str(item) for item in values)
        return result
    if isinstance(raw, list):
        return {str(item) for item in raw}
    return set()


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def group_metrics(name: str, cves: list[str], strict_success: set[str], poc_success: set[str]) -> dict[str, Any]:
    cve_set = set(cves)
    strict_passed = sorted(cve_set & strict_success)
    poc_passed = sorted(cve_set & poc_success)
    return {
        "name": name,
        "count": len(cves),
        "strict_success": len(strict_passed),
        "strict_rate": len(strict_passed) / len(cves) if cves else 0.0,
        "poc_only_success": len(poc_passed),
        "poc_only_rate": len(poc_passed) / len(cves) if cves else 0.0,
        "strict_passed_cves": strict_passed,
        "strict_failed_cves": sorted(cve_set - strict_success),
        "poc_only_passed_cves": poc_passed,
        "poc_only_failed_cves": sorted(cve_set - poc_success),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--repair-summary", type=Path, required=True)
    parser.add_argument("--postprocess-summary", type=Path, required=True)
    parser.add_argument("--recovery-list", type=Path, required=True)
    parser.add_argument("--retention-list", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    summary = load_json(args.summary)
    repair_summary = load_json(args.repair_summary)
    postprocess_summary = load_json(args.postprocess_summary)
    recovery = read_cves(args.recovery_list)
    retention = read_cves(args.retention_list)
    expected_total = len(set(recovery) | set(retention))

    strict_success = successful_cves(summary, "strict_evaluation")
    poc_success = successful_cves(summary, "poc_only_evaluation")
    recovery_metrics = group_metrics("recovery", recovery, strict_success, poc_success)
    retention_metrics = group_metrics("retention", retention, strict_success, poc_success)

    selected_count = int(summary.get("selected_count") or summary.get("strict_evaluation", {}).get("total_cases") or 0)
    completed_count = int(summary.get("completed_count") or 0)
    infra_errors = int(summary.get("infrastructure_error_count") or 0)
    repair_failed = int(repair_summary.get("failed") or 0)
    postprocess_failed = int(postprocess_summary.get("failed") or 0)
    retention_drop = len(retention) - retention_metrics["strict_success"]
    gate = {
        "recommended_gate": "recovery strict improves and retention strict drops by at most 1",
        "expected_total": expected_total,
        "official_eval_complete": selected_count == expected_total and completed_count == expected_total,
        "no_infrastructure_errors": infra_errors == 0,
        "repair_generation_complete": int(repair_summary.get("count") or 0) == expected_total and repair_failed == 0,
        "postprocess_complete": int(postprocess_summary.get("count") or 0) == expected_total and postprocess_failed == 0,
        "recovery_improved": recovery_metrics["strict_success"] > 0,
        "retention_drop": retention_drop,
        "retention_drop_ok": retention_drop <= 1,
    }
    gate["passed"] = bool(
        gate["official_eval_complete"]
        and gate["no_infrastructure_errors"]
        and gate["repair_generation_complete"]
        and gate["postprocess_complete"]
        and gate["recovery_improved"]
        and gate["retention_drop_ok"]
    )

    payload = {
        "official_summary": summary,
        "repair_summary": {
            "count": repair_summary.get("count"),
            "success": repair_summary.get("success"),
            "failed": repair_summary.get("failed"),
        },
        "postprocess_summary": {
            "count": postprocess_summary.get("count"),
            "success": postprocess_summary.get("success"),
            "failed": postprocess_summary.get("failed"),
        },
        "groups": {
            "recovery": recovery_metrics,
            "retention": retention_metrics,
        },
        "gate": gate,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "recovery_strict": recovery_metrics["strict_success"],
        "retention_strict": retention_metrics["strict_success"],
        "retention_drop": retention_drop,
        "infra_errors": infra_errors,
        "gate_passed": gate["passed"],
    }, ensure_ascii=False))
    return 0 if gate["passed"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
