#!/usr/bin/env python3
"""Standalone, resumable PatchEval evaluator backed only by Sandbox API."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sys
import threading
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sandbox_api import Sandbox, map_image

MAX_LOG_CHARS = int(os.getenv("PATCHEVAL_EVAL_MAX_LOG_CHARS", "2000000"))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + f".{os.getpid()}.{threading.get_ident()}.tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def load_records(path: Path) -> List[Dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError(f"expected JSON array in {path}")
        records = data
    else:
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not all(isinstance(row, dict) for row in records):
        raise ValueError(f"every record in {path} must be an object")
    return records


def normalize_cve(value: Any) -> str:
    cve = str(value or "").strip()
    if "/" in cve:
        cve = cve.rsplit("/", 1)[-1].split(":", 1)[0]
    return cve.upper()


def validate_patches(records: Iterable[Dict[str, Any]], expected_count: int) -> List[Dict[str, str]]:
    patches: List[Dict[str, str]] = []
    seen = set()
    for index, row in enumerate(records, start=1):
        cve = normalize_cve(row.get("cve") or row.get("cve_id") or row.get("problem_id"))
        if not re.fullmatch(r"CVE-\d{4}-\d+", cve):
            raise ValueError(f"record {index} has invalid CVE id: {cve!r}")
        if cve in seen:
            raise ValueError(f"duplicate patch record: {cve}")
        if "fix_patch" not in row:
            raise ValueError(f"record {index} ({cve}) is missing fix_patch")
        fix_patch = row["fix_patch"]
        if fix_patch is None:
            fix_patch = ""
        if not isinstance(fix_patch, str):
            raise ValueError(f"record {index} ({cve}) fix_patch must be a string")
        patches.append({"cve": cve, "fix_patch": fix_patch, "language": str(row.get("language") or "")})
        seen.add(cve)
    if expected_count > 0 and len(patches) != expected_count:
        raise ValueError(f"expected exactly {expected_count} unique patch records, found {len(patches)}")
    return patches


def load_languages(path: Path) -> Dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"metadata must be a JSON array: {path}")
    languages = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        cve = normalize_cve(row.get("cve_id") or row.get("cve") or row.get("problem_id"))
        language = row.get("programming_language") or row.get("language")
        if cve and language:
            languages[cve] = str(language)
    return languages


def classify_failure(text: str, language: str) -> str:
    lowered = text.lower()
    if "patch does not apply" in lowered or "error: corrupt patch at line" in lowered:
        return "apply_fail"
    if language == "Python":
        return "compilation_fail" if "SyntaxError" in text or "IndentationError" in text else "validation_fail"
    if language == "JavaScript":
        return "compilation_fail" if "SyntaxError" in text or "TypeError" in text else "validation_fail"
    if language == "Go":
        compile_pattern = re.search(r"^.*\.go:\d+:\d+: ", text, re.MULTILINE)
        return "compilation_fail" if compile_pattern and "panic:" not in text else "validation_fail"
    return "validation_fail"


def bounded(text: str) -> str:
    if len(text) <= MAX_LOG_CHARS:
        return text
    half = MAX_LOG_CHARS // 2
    return text[:half] + f"\n...[truncated {len(text) - MAX_LOG_CHARS} chars]...\n" + text[-half:]


@dataclass
class CommandResult:
    name: str
    command: str
    rc: int
    stdout: str
    stderr: str
    elapsed_seconds: float


@dataclass
class EvalResult:
    status: str
    cve: str
    language: str
    image: str
    sandbox_id: str
    strict_success: bool
    poc_success: bool
    unit_test_success: Optional[bool]
    validation_type: str
    infrastructure_error: bool
    error: str
    started_at: str
    finished_at: str
    elapsed_seconds: float
    patch_bytes: int


class SampleEvaluator:
    def __init__(self, output_dir: Path, command_timeout: int, start_retries: int, retry_delay: float):
        self.output_dir = output_dir
        self.command_timeout = command_timeout
        self.start_retries = start_retries
        self.retry_delay = retry_delay

    def _run(self, sandbox: Sandbox, name: str, command: str, timeout: Optional[int] = None) -> CommandResult:
        started = time.monotonic()
        rc, stdout, stderr = sandbox.exec(command, timeout=timeout or self.command_timeout)
        return CommandResult(
            name=name,
            command=command,
            rc=rc,
            stdout=bounded(stdout),
            stderr=bounded(stderr),
            elapsed_seconds=round(time.monotonic() - started, 3),
        )

    def _write_log(self, cve: str, commands: List[CommandResult], error: str = "") -> None:
        chunks = []
        for result in commands:
            chunks.append(
                f"===== {result.name} rc={result.rc} elapsed={result.elapsed_seconds}s =====\n"
                f"command: {result.command}\n--- stdout ---\n{result.stdout or '<empty>'}\n"
                f"--- stderr ---\n{result.stderr or '<empty>'}\n"
            )
        if error:
            chunks.append(f"===== infrastructure_error =====\n{error}\n")
        log_path = self.output_dir / "logs" / f"{cve}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("\n".join(chunks), encoding="utf-8")

    def evaluate(self, patch: Dict[str, str], language: str) -> EvalResult:
        cve = patch["cve"]
        fix_patch = patch["fix_patch"]
        image_name = f"ghcr.io/anonymous2578-data/{cve.lower()}:latest"
        image_uri = map_image(image_name)
        start_iso = utc_now()
        start_time = time.monotonic()
        sandbox: Optional[Sandbox] = None
        sandbox_id = ""
        commands: List[CommandResult] = []
        try:
            last_error = ""
            for attempt in range(1, self.start_retries + 1):
                try:
                    sandbox = Sandbox.create(image_name, cve)
                    sandbox_id = sandbox.id
                    break
                except Exception as exc:
                    last_error = f"sandbox start attempt {attempt}/{self.start_retries}: {exc}"
                    if attempt < self.start_retries:
                        time.sleep(self.retry_delay)
            if sandbox is None:
                raise RuntimeError(last_error or "sandbox creation failed")

            sandbox.write_text("/workspace/fix.patch", fix_patch + ("" if fix_patch.endswith("\n") else "\n"))
            commands.append(self._run(sandbox, "prepare_before_poc", "cd /workspace && bash prepare.sh"))
            commands.append(self._run(sandbox, "poc", "cd /workspace && bash fix-run.sh"))
            poc_success = commands[-1].rc == 0

            unit_success: Optional[bool] = None
            validation_type: str
            if poc_success:
                commands.append(self._run(sandbox, "prepare_before_unit_test", "cd /workspace && bash prepare.sh"))
                exists = self._run(sandbox, "unit_test_exists", "test -f /workspace/unit_test.sh")
                commands.append(exists)
                if exists.rc == 0:
                    commands.append(self._run(sandbox, "unit_test", "cd /workspace && bash unit_test.sh"))
                    unit_success = commands[-1].rc == 0
                else:
                    unit_success = True
                validation_type = "Repair Success" if unit_success else classify_failure(
                    commands[-1].stdout + "\n" + commands[-1].stderr, language
                )
            else:
                validation_type = classify_failure(commands[-1].stdout + "\n" + commands[-1].stderr, language)

            strict_success = bool(poc_success and unit_success)
            self._write_log(cve, commands)
            return EvalResult(
                status="complete",
                cve=cve,
                language=language,
                image=image_uri,
                sandbox_id=sandbox_id,
                strict_success=strict_success,
                poc_success=poc_success,
                unit_test_success=unit_success,
                validation_type=validation_type,
                infrastructure_error=False,
                error="",
                started_at=start_iso,
                finished_at=utc_now(),
                elapsed_seconds=round(time.monotonic() - start_time, 3),
                patch_bytes=len(fix_patch.encode("utf-8")),
            )
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            self._write_log(cve, commands, error + "\n" + traceback.format_exc())
            return EvalResult(
                status="complete",
                cve=cve,
                language=language,
                image=image_uri,
                sandbox_id=sandbox_id,
                strict_success=False,
                poc_success=False,
                unit_test_success=None,
                validation_type="infrastructure_error",
                infrastructure_error=True,
                error=error,
                started_at=start_iso,
                finished_at=utc_now(),
                elapsed_seconds=round(time.monotonic() - start_time, 3),
                patch_bytes=len(fix_patch.encode("utf-8")),
            )
        finally:
            if sandbox is not None:
                sandbox.stop()


def read_completed(path: Path) -> Optional[EvalResult]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("status") != "complete":
            return None
        return EvalResult(**data)
    except (OSError, ValueError, TypeError):
        return None


def build_summary(
    source_count: int,
    source_nonempty_count: int,
    selected: List[Dict[str, str]],
    results: List[EvalResult],
) -> Dict[str, Any]:
    selected_ids = [patch["cve"] for patch in selected]
    completed_by_cve = {result.cve: result for result in results}
    missing = [cve for cve in selected_ids if cve not in completed_by_cve]
    strict = [result.cve for result in results if result.strict_success]
    poc = [result.cve for result in results if result.poc_success]
    infra = [result.cve for result in results if result.infrastructure_error]
    failure_buckets: Dict[str, List[str]] = defaultdict(list)
    language_counts = Counter()
    strict_language_counts = Counter()
    poc_language_counts = Counter()
    for result in results:
        language_counts[result.language] += 1
        if result.strict_success:
            strict_language_counts[result.language] += 1
        if result.poc_success:
            poc_language_counts[result.language] += 1
        if not result.strict_success:
            failure_buckets[f"{result.language}_{result.validation_type}"].append(result.cve)
    denominator = len(selected)
    return {
        "generated_at": utc_now(),
        "source_patch_count": source_count,
        "source_nonempty_patch_count": source_nonempty_count,
        "selected_nonempty_patch_count": sum(bool(patch["fix_patch"].strip()) for patch in selected),
        "selected_count": denominator,
        "completed_count": len(results),
        "missing_count": len(missing),
        "missing_cves": missing,
        "strict_evaluation": {
            "total_cases": denominator,
            "total_success": len(strict),
            "pass_rate": round(100 * len(strict) / denominator, 2) if denominator else 0.0,
            "successful_cves": strict,
            "success_breakdown": dict(sorted(strict_language_counts.items())),
        },
        "poc_only_evaluation": {
            "total_cases": denominator,
            "total_success": len(poc),
            "pass_rate": round(100 * len(poc) / denominator, 2) if denominator else 0.0,
            "successful_cves": poc,
            "success_breakdown": dict(sorted(poc_language_counts.items())),
        },
        "language_counts": dict(sorted(language_counts.items())),
        "failure_analysis": {
            "breakdown": {key: len(value) for key, value in sorted(failure_buckets.items())},
            "failed_cves": dict(sorted(failure_buckets.items())),
        },
        "infrastructure_error_count": len(infra),
        "infrastructure_error_cves": infra,
    }


def summary_text(summary: Dict[str, Any]) -> str:
    strict = summary["strict_evaluation"]
    poc = summary["poc_only_evaluation"]
    lines = [
        "PatchEval Sandbox Evaluation",
        f"source_patch_count={summary['source_patch_count']}",
        f"selected_count={summary['selected_count']}",
        f"completed_count={summary['completed_count']}",
        f"missing_count={summary['missing_count']}",
        f"strict={strict['total_success']}/{strict['total_cases']} ({strict['pass_rate']:.2f}%)",
        f"poc_only={poc['total_success']}/{poc['total_cases']} ({poc['pass_rate']:.2f}%)",
        f"infrastructure_error_count={summary['infrastructure_error_count']}",
        "failure_breakdown=" + json.dumps(summary["failure_analysis"]["breakdown"], ensure_ascii=False, sort_keys=True),
    ]
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--patch-file", type=Path, required=True)
    parser.add_argument("--input-file", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--expected-count", type=int, default=230)
    parser.add_argument("--max-workers", type=int, default=20)
    parser.add_argument("--command-timeout", type=int, default=900)
    parser.add_argument("--start-retries", type=int, default=3)
    parser.add_argument("--start-retry-delay", type=float, default=30.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--cve", action="append", default=[])
    parser.add_argument("--rerun", action="store_true")
    parser.add_argument("--preflight", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.max_workers < 1 or args.command_timeout < 1 or args.start_retries < 1:
        raise ValueError("worker, timeout, and retry values must be positive")
    patch_file = args.patch_file.expanduser().resolve()
    input_file = args.input_file.expanduser().resolve()
    output_dir = args.output_dir.expanduser().resolve()
    if not patch_file.is_file() or not input_file.is_file():
        raise FileNotFoundError("patch-file and input-file must exist")
    patches = validate_patches(load_records(patch_file), args.expected_count)
    languages = load_languages(input_file)
    missing_languages = [patch["cve"] for patch in patches if not patch["language"] and patch["cve"] not in languages]
    if missing_languages:
        raise ValueError(f"metadata has no programming language for {len(missing_languages)} CVEs: {missing_languages[:10]}")

    requested = {normalize_cve(cve) for cve in args.cve}
    selected = [patch for patch in patches if not requested or patch["cve"] in requested]
    if requested:
        missing_requested = sorted(requested - {patch["cve"] for patch in selected})
        if missing_requested:
            raise ValueError(f"requested CVEs not found in patch file: {missing_requested}")
    if args.limit is not None:
        if args.limit < 1:
            raise ValueError("--limit must be positive")
        selected = selected[:args.limit]
    if not selected:
        raise ValueError("no samples selected")

    output_dir.mkdir(parents=True, exist_ok=True)
    patch_hash = file_sha256(patch_file)
    input_hash = file_sha256(input_file)
    manifest_path = output_dir / "manifest.json"
    if manifest_path.is_file() and not args.rerun:
        old_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        old_patch_hash = old_manifest.get("patch_file_sha256")
        old_input_hash = old_manifest.get("input_file_sha256")
        has_records = any((output_dir / "records").glob("*.json"))
        if has_records and (old_patch_hash != patch_hash or old_input_hash != input_hash):
            raise ValueError(
                "output directory contains records for different input hashes; "
                "choose a new output directory or use --rerun explicitly"
            )
    source_nonempty_count = sum(bool(patch["fix_patch"].strip()) for patch in patches)
    manifest = {
        "created_at": utc_now(),
        "patch_file": str(patch_file),
        "patch_file_sha256": patch_hash,
        "input_file": str(input_file),
        "input_file_sha256": input_hash,
        "expected_count": args.expected_count,
        "source_patch_count": len(patches),
        "source_nonempty_patch_count": source_nonempty_count,
        "selected_count": len(selected),
        "selected_cves": [patch["cve"] for patch in selected],
        "max_workers": args.max_workers,
        "command_timeout": args.command_timeout,
        "sandbox_api_base": os.getenv("SANDBOX_API_BASE", "https://h.pjlab.org.cn/brainbox/v1"),
        "sandbox_project": os.getenv("SANDBOX_PROJECT", "ailab-ai4good1"),
        "image_map_file": os.getenv("PATCHEVAL_SANDBOX_IMAGE_MAP_FILE", ""),
    }
    atomic_json(manifest_path, manifest)
    if args.preflight:
        print(
            f"preflight_ok source_patch_count={len(patches)} selected_count={len(selected)} "
            f"nonempty_patch_count={manifest['source_nonempty_patch_count']} output_dir={output_dir}"
        )
        return 0

    if not (os.getenv("OPEN_SANDBOX_API_KEY") or os.getenv("SANDBOX_API_KEY") or
            ((os.getenv("SANDBOX_AK") or os.getenv("OPEN_SANDBOX_AK")) and
             (os.getenv("SANDBOX_SK") or os.getenv("OPEN_SANDBOX_SK")))):
        raise RuntimeError("Sandbox API credential is required; it will not be printed or stored")

    evaluator = SampleEvaluator(output_dir, args.command_timeout, args.start_retries, args.start_retry_delay)
    results: List[EvalResult] = []
    pending = []
    for patch in selected:
        record_path = output_dir / "records" / f"{patch['cve']}.json"
        existing = None if args.rerun else read_completed(record_path)
        if existing:
            results.append(existing)
        else:
            pending.append(patch)
    print(f"evaluation_start selected={len(selected)} resumed={len(results)} pending={len(pending)} workers={args.max_workers}")

    with ThreadPoolExecutor(max_workers=args.max_workers) as executor:
        future_to_patch = {
            executor.submit(evaluator.evaluate, patch, patch["language"] or languages[patch["cve"]]): patch
            for patch in pending
        }
        for completed_index, future in enumerate(as_completed(future_to_patch), start=1):
            patch = future_to_patch[future]
            try:
                result = future.result()
            except Exception as exc:
                result = EvalResult(
                    status="complete", cve=patch["cve"], language=patch["language"] or languages[patch["cve"]],
                    image=map_image(f"ghcr.io/anonymous2578-data/{patch['cve'].lower()}:latest"), sandbox_id="",
                    strict_success=False, poc_success=False, unit_test_success=None,
                    validation_type="infrastructure_error", infrastructure_error=True,
                    error=f"executor error: {type(exc).__name__}: {exc}", started_at=utc_now(), finished_at=utc_now(),
                    elapsed_seconds=0.0, patch_bytes=len(patch["fix_patch"].encode("utf-8")),
                )
            atomic_json(output_dir / "records" / f"{result.cve}.json", asdict(result))
            results.append(result)
            print(
                f"sample_done {completed_index}/{len(pending)} cve={result.cve} "
                f"strict={int(result.strict_success)} poc={int(result.poc_success)} "
                f"infra_error={int(result.infrastructure_error)} type={result.validation_type}"
            )
            current = build_summary(len(patches), source_nonempty_count, selected, results)
            atomic_json(output_dir / "summary.json", current)
            (output_dir / "summary.txt").write_text(summary_text(current), encoding="utf-8")

    results.sort(key=lambda result: result.cve)
    summary = build_summary(len(patches), source_nonempty_count, selected, results)
    atomic_json(output_dir / "summary.json", summary)
    report = summary_text(summary)
    (output_dir / "summary.txt").write_text(report, encoding="utf-8")
    print(report, end="")
    return 0 if summary["missing_count"] == 0 else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("interrupted; completed records remain resumable", file=sys.stderr)
        raise SystemExit(130)
