#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures as futures
import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
PACK_ROOT = ROOT.parent
LOCAL_PATCHEVAL_DIR = PACK_ROOT / "patcheval_minimal"
PATCHEVAL_ROOT = Path(os.environ.get("PATCHEVAL_ROOT", "/home/liuqingyu/PatchEval"))
OPENCODE_DIR = Path(os.environ.get("PATCHEVAL_OPENCODE_DIR", str(PATCHEVAL_ROOT / "patcheval" / "exp_agent" / "opencode")))
TEMPLATES_DIR = Path(os.environ.get("PATCHEVAL_TEMPLATES_DIR", str(PATCHEVAL_ROOT / "templates")))

def _place_sys_path(path: Path, index: int) -> None:
    value = str(path)
    sys.path[:] = [item for item in sys.path if item != value]
    sys.path.insert(index, value)


_place_sys_path(LOCAL_PATCHEVAL_DIR, 0)
if OPENCODE_DIR != LOCAL_PATCHEVAL_DIR:
    _place_sys_path(OPENCODE_DIR, 1)

from patcheval.dataset import CVERecord, load_dataset
from patcheval.docker_utils import pull_image_with_retry, run_work_container_no_mount, stop_container
from patcheval.opencode_runner import DEFAULT_OPENCODE_VERSION, OpenCodeRunner
from patcheval.patch import get_patch_stats, validate_patch, write_patch_file

LOGGER = logging.getLogger("mas-repair-agent")


def remove_local_image(image_name: str, logger: logging.Logger) -> bool:
    from patcheval.docker_image_cache import remove_local_image as _remove_local_image

    return _remove_local_image(image_name, logger=logger)


def model_slug(model: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", model).strip("_")
    return slug or "repair_agent"


def load_existing_result(process_log: Path) -> Dict[str, Any] | None:
    if not process_log.exists():
        return None
    try:
        return json.loads(process_log.read_text(encoding="utf-8"))
    except Exception:
        return None


def write_jsonl(path: Path, item: Dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(item, ensure_ascii=False) + "\n")


def save_repair_plan_artifact(outputs: Path, record: CVERecord, opencode: Any, result: Dict[str, Any]) -> Optional[Path]:
    plan_path = outputs / "repair_plans" / f"{record.cve_id}.json"
    existing_found = bool(result.get("repair_plan_found")) and plan_path.exists()
    result["repair_plan_path"] = str(plan_path)
    result["repair_plan_found"] = existing_found
    result["repair_plan_error"] = ""
    try:
        content = opencode._exec_in_container("cat", "/workspace/repair-plan.json")
    except Exception as exc:
        result["repair_plan_error"] = str(exc)
        return None

    if not content.strip():
        result["repair_plan_error"] = "repair plan was empty"
        return None

    plan_path.parent.mkdir(parents=True, exist_ok=True)
    plan_path.write_text(content, encoding="utf-8")
    result["repair_plan_found"] = True
    return plan_path


def run_one(record: CVERecord, args: argparse.Namespace, semaphore: threading.Semaphore) -> Dict[str, Any]:
    start = time.time()
    outputs = Path(args.outputs_root)
    candidate_path = outputs / "candidate_patches" / f"{record.cve_id}.patch"
    process_log = outputs / "process_logs" / f"{record.cve_id}.process.json"

    if args.resume:
        existing = load_existing_result(process_log)
        if existing and existing.get("is_success") and candidate_path.exists() and candidate_path.stat().st_size > 0:
            existing = dict(existing)
            existing["skipped_resume"] = True
            return existing
        if existing and candidate_path.exists():
            existing = dict(existing)
            existing["skipped_resume"] = True
            return existing

    result: Dict[str, Any] = {
        "problem_id": record.problem_id,
        "cve_id": record.cve_id,
        "is_success": False,
        "agent_duration": 0.0,
        "total_duration": 0.0,
        "container_id": "",
        "patch_stats": {},
        "error_message": "",
        "stage": "initialization",
        "strategy": args.strategy,
        "agent": "opencode-repair-candidate",
        "model": args.model,
        "base_url": args.base_url,
        "fixed_candidate_path": "/workspace/candidate-cve-fix.patch",
        "repair_plan_path": str(outputs / "repair_plans" / f"{record.cve_id}.json"),
        "repair_plan_found": False,
        "repair_plan_error": "",
        "repair_plan_mode": "in_agent_phase_2_5",
    }

    container_id = ""
    opencode: OpenCodeRunner | None = None
    container_name = f"bench.{record.problem_id}.{model_slug(args.model)}.repair_candidate.work"
    try:
        result["stage"] = "docker_pull"
        pull_image_with_retry(record.image_name, semaphore)

        result["stage"] = "work_container"
        container_id = run_work_container_no_mount(record.image_name, record.problem_id, semaphore, f"{model_slug(args.model)}.repair_candidate")
        result["container_id"] = container_id

        opencode = OpenCodeRunner(
            container_id=container_id,
            work_dir=record.work_dir,
            model=args.model,
            base_url=args.base_url,
            api_key=os.environ.get(args.api_key_env, ""),
            opencode_version=args.opencode_version,
            allow_git_diff_fallback=args.allow_git_diff_fallback,
            enable_detailed_logging=True,
            patch_output_path="/workspace/candidate-cve-fix.patch",
        )

        result["stage"] = "opencode_setup"
        if not opencode.setup_environment(record, args.strategy):
            raise RuntimeError("OpenCode environment setup failed")

        result["stage"] = "repair_agent_execution"
        agent_start = time.time()
        success, output_log, patch_content = opencode.execute_cve_repair(args.strategy, args.agent_timeout_seconds)
        result["agent_duration"] = time.time() - agent_start

        result["stage"] = "candidate_patch_processing"
        save_repair_plan_artifact(outputs, record, opencode, result)
        if patch_content and not validate_patch(patch_content, relaxed=True):
            LOGGER.warning("%s candidate patch did not pass relaxed validation; saving for inspection", record.cve_id)
        result["patch_stats"] = get_patch_stats(patch_content)
        result["is_success"] = bool(success and patch_content.strip())

        result["stage"] = "output_writing"
        write_patch_file(patch_content, candidate_path)
        log = dict(result)
        log.update(
            {
                "opencode_output": output_log,
                "container_logs": opencode.get_container_logs(),
                "detailed_process": opencode.get_detailed_process_log(),
                "candidate_patch_chars": len(patch_content),
            }
        )
        (outputs / "agent_logs" / f"{record.cve_id}.repair_agent.log").write_text(
            json.dumps(log, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        result["stage"] = "completed"
        result["total_duration"] = time.time() - start
    except Exception as exc:
        result["error_message"] = str(exc)
        result["is_success"] = False
        result["total_duration"] = time.time() - start
        try:
            failed = dict(result)
            if opencode:
                failed["container_logs"] = opencode.get_container_logs()
                failed["detailed_process"] = opencode.get_detailed_process_log()
            (outputs / "agent_logs" / f"{record.cve_id}.repair_agent_failed.log").write_text(
                json.dumps(failed, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except Exception as log_exc:
            LOGGER.warning("failed to write failure log: %s", log_exc)
    finally:
        if container_id and not args.keep_container:
            try:
                stop_container(container_name)
            except Exception as cleanup_exc:
                LOGGER.warning("container cleanup failed: %s", cleanup_exc)
        if container_id and args.cleanup_local_image:
            try:
                remove_local_image(record.image_name, logger=LOGGER)
            except Exception as cleanup_exc:
                LOGGER.warning("image cleanup failed: %s", cleanup_exc)

    process_log.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_jsonl(outputs / "run_index.jsonl", {**result, "timestamp": time.time()})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the first-stage repair agent and export candidate patches.")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--outputs-root", required=True)
    parser.add_argument("--strategy", default="repair_agent_candidate")
    parser.add_argument("--model", default=os.environ.get("PATCHEVAL_MODEL", "glm/glm-5.2"))
    parser.add_argument("--base-url", default=os.environ.get("PATCHEVAL_BASE_URL", "http://api.pjlab.org.cn/v1"))
    parser.add_argument("--api-key-env", default="GLM_API_KEY")
    parser.add_argument("--max-workers", type=int, default=6)
    parser.add_argument("--agent-timeout-seconds", type=int, default=1800)
    parser.add_argument("--opencode-version", default=DEFAULT_OPENCODE_VERSION)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--keep-container", action="store_true")
    parser.add_argument("--cleanup-local-image", action="store_true")
    parser.add_argument("--allow-git-diff-fallback", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

    os.environ.setdefault("PATCHEVAL_TEMPLATES_DIR", str(TEMPLATES_DIR))
    outputs = Path(args.outputs_root)
    for sub in ["candidate_patches", "agent_logs", "process_logs", "repair_plans"]:
        (outputs / sub).mkdir(parents=True, exist_ok=True)

    records = load_dataset(Path(args.dataset))
    start = time.time()
    print(json.dumps({"event": "repair_batch_start", "count": len(records), "outputs_root": args.outputs_root}, ensure_ascii=False), flush=True)
    results: List[Dict[str, Any]] = []
    semaphore = threading.Semaphore(args.max_workers)
    with futures.ThreadPoolExecutor(max_workers=args.max_workers) as executor:
        future_to_record = {executor.submit(run_one, record, args, semaphore): record for record in records}
        for idx, fut in enumerate(futures.as_completed(future_to_record), start=1):
            record = future_to_record[fut]
            try:
                result = fut.result()
            except Exception as exc:
                result = {"cve_id": record.cve_id, "problem_id": record.problem_id, "is_success": False, "stage": "batch_exception", "error_message": str(exc)}
            results.append(result)
            print(
                json.dumps(
                    {
                        "event": "repair_record_done",
                        "completed": idx,
                        "total": len(records),
                        "cve_id": record.cve_id,
                        "is_success": bool(result.get("is_success")),
                        "stage": result.get("stage"),
                        "error": str(result.get("error_message", ""))[:300],
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )

    summary = {
        "count": len(records),
        "success": sum(1 for item in results if item.get("is_success")),
        "failed": sum(1 for item in results if not item.get("is_success")),
        "duration_seconds": time.time() - start,
        "outputs_root": args.outputs_root,
        "agent": "opencode-repair-candidate",
        "model": args.model,
        "strategy": args.strategy,
        "results": results,
    }
    (outputs / "repair_batch_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"event": "repair_batch_complete", "count": summary["count"], "success": summary["success"], "failed": summary["failed"]}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
