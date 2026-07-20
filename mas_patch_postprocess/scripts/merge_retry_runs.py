#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path
from typing import Any


def read_cve_list(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _copy_if_exists(src: Path, dst: Path) -> bool:
    if not src.exists():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return True


def _repair_root(outputs_root: Path, run: str) -> Path:
    return outputs_root / run / "repair_agent"


def _patch_path(outputs_root: Path, run: str, cve: str) -> Path:
    return _repair_root(outputs_root, run) / "candidate_patches" / f"{cve}.patch"


def _artifact_path(outputs_root: Path, run: str, subdir: str, cve: str, suffix: str) -> Path:
    return _repair_root(outputs_root, run) / subdir / f"{cve}{suffix}"


def build_synthetic_retry_run(
    *,
    outputs_root: Path,
    retry_runs: list[str],
    destination_run: str,
    cve_list_path: Path,
) -> dict[str, Any]:
    if not retry_runs:
        raise ValueError("at least one retry run is required")

    cves = read_cve_list(cve_list_path)
    destination = _repair_root(outputs_root, destination_run)
    for subdir in ["candidate_patches", "repair_plans", "process_logs", "agent_logs"]:
        (destination / subdir).mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    sources: dict[str, dict[str, Any]] = {}
    unresolved: list[str] = []
    empty_candidates: dict[str, list[str]] = {}

    for cve in cves:
        selected_run = ""
        selected_patch: Path | None = None
        empty_runs: list[str] = []
        missing_runs: list[str] = []

        for run in retry_runs:
            patch = _patch_path(outputs_root, run, cve)
            if patch.exists() and patch.stat().st_size > 0:
                selected_run = run
                selected_patch = patch
                break
            if patch.exists():
                empty_runs.append(run)
            else:
                missing_runs.append(run)

        if selected_patch is None:
            unresolved.append(cve)
            empty_candidates[cve] = empty_runs
            for run in retry_runs:
                patch = _patch_path(outputs_root, run, cve)
                if patch.exists():
                    selected_run = run
                    selected_patch = patch
                    break

        out_patch = destination / "candidate_patches" / f"{cve}.patch"
        if selected_patch is not None:
            _copy_if_exists(selected_patch, out_patch)
        else:
            out_patch.write_text("", encoding="utf-8")

        if selected_run:
            for subdir, suffix in [
                ("repair_plans", ".json"),
                ("process_logs", ".process.json"),
                ("agent_logs", ".repair_agent.log"),
            ]:
                _copy_if_exists(
                    _artifact_path(outputs_root, selected_run, subdir, cve, suffix),
                    destination / subdir / f"{cve}{suffix}",
                )

        process_log = load_json(destination / "process_logs" / f"{cve}.process.json")
        result = dict(process_log) if process_log else {"problem_id": cve, "cve_id": cve}
        result.update(
            {
                "problem_id": cve,
                "cve_id": cve,
                "synthetic_retry_source_run": selected_run,
                "synthetic_retry_patch_chars": out_patch.stat().st_size,
                "is_success": out_patch.stat().st_size > 0,
                "stage": result.get("stage") or "synthetic_retry_merge",
            }
        )
        results.append(result)
        sources[cve] = {
            "selected_run": selected_run,
            "selected_patch": str(selected_patch) if selected_patch else "",
            "synthetic_patch": str(out_patch),
            "synthetic_patch_chars": out_patch.stat().st_size,
            "empty_candidate_runs": empty_runs,
            "missing_candidate_runs": missing_runs,
        }

    summary = {
        "count": len(cves),
        "success": sum(1 for item in results if item.get("is_success")),
        "failed": sum(1 for item in results if not item.get("is_success")),
        "duration_seconds": 0,
        "outputs_root": str(destination),
        "agent": "opencode-repair-candidate-synthetic-retry",
        "retry_runs": retry_runs,
        "destination_run": destination_run,
        "results": results,
    }
    provenance = {
        "created_at_epoch": time.time(),
        "retry_runs": retry_runs,
        "destination_run": destination_run,
        "count": len(cves),
        "synthetic_nonempty": summary["success"],
        "synthetic_empty": summary["failed"],
        "unresolved": unresolved,
        "empty_candidates": empty_candidates,
        "sources": sources,
    }
    summary["provenance"] = provenance

    (destination / "repair_batch_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (destination / "merge_provenance.json").write_text(
        json.dumps(provenance, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Merge multiple retry repair runs into one synthetic retry run.")
    parser.add_argument("--outputs-root", type=Path, required=True)
    parser.add_argument("--retry-run", action="append", required=True, dest="retry_runs")
    parser.add_argument("--destination-run", required=True)
    parser.add_argument("--cve-list", type=Path, required=True)
    args = parser.parse_args()

    summary = build_synthetic_retry_run(
        outputs_root=args.outputs_root,
        retry_runs=args.retry_runs,
        destination_run=args.destination_run,
        cve_list_path=args.cve_list,
    )
    print(
        json.dumps(
            {
                "destination_run": args.destination_run,
                "count": summary["count"],
                "success": summary["success"],
                "failed": summary["failed"],
                "unresolved": summary["provenance"]["unresolved"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
