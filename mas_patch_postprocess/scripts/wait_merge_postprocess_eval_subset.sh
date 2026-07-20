#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACK_ROOT="$(cd "$ROOT/.." && pwd)"
PY="${PYTHON_BIN:-python3}"
SKILL_DIR="${PJLAB_SANDBOX_SKILL_DIR:-${CODEX_HOME:-$HOME/.codex}/skills/pjlab-sandbox}"
SANDBOX_EVAL="${PATCHEVAL_SANDBOX_EVAL_SCRIPT:-$PACK_ROOT/sandbox_tools/run_patcheval_sandbox_eval.py}"

MAIN_RUN="${MAIN_RUN:?MAIN_RUN is required}"
RETRY_RUN="${RETRY_RUN:?RETRY_RUN is required}"
COMBINED_RUN="${COMBINED_RUN:?COMBINED_RUN is required}"
CVE_LIST="${CVE_LIST:-$ROOT/manifests/reflection_subset/subset_42_recovery24_retention18.txt}"
RECOVERY_LIST="${RECOVERY_LIST:-$ROOT/manifests/reflection_subset/recovery_24_baseline_pass_plan39_fail.txt}"
RETENTION_LIST="${RETENTION_LIST:-$ROOT/manifests/reflection_subset/retention_18_plan39_pass_baseline_fail.txt}"
DATASET_PATH="${DATASET_PATH:-$ROOT/datasets/${MAIN_RUN}.jsonl}"
INPUT_FILE="${INPUT_FILE:-$PACK_ROOT/patcheval_minimal/patcheval/datasets/input.json}"

BASE_URL="${BASE_URL:-${PATCHEVAL_BASE_URL:-http://api.pjlab.org.cn/v1}}"
API_KEY_ENV="${API_KEY_ENV:-GLM_API_KEY}"
POSTPROCESS_MODEL="${POSTPROCESS_MODEL:-glm-5.2}"
POSTPROCESS_MAX_WORKERS="${POSTPROCESS_MAX_WORKERS:-4}"
EVAL_MAX_WORKERS="${EVAL_MAX_WORKERS:-12}"
WAIT_INTERVAL_SECONDS="${WAIT_INTERVAL_SECONDS:-60}"
MAX_WAIT_SECONDS="${MAX_WAIT_SECONDS:-28800}"

export PATCHEVAL_ROOT="${PATCHEVAL_ROOT:-$PACK_ROOT/patcheval_minimal}"
export PATCHEVAL_OPENCODE_DIR="${PATCHEVAL_OPENCODE_DIR:-$PACK_ROOT/patcheval_minimal}"
export PATCHEVAL_TEMPLATES_DIR="${PATCHEVAL_TEMPLATES_DIR:-$PACK_ROOT/patcheval_minimal/templates}"
export OPENCODE_DATASET="${OPENCODE_DATASET:-$PACK_ROOT/patcheval_minimal/dataset.jsonl}"
export INPUT_FILE
export PYTHONPATH="$PACK_ROOT/patcheval_minimal:$PACK_ROOT/sandbox_tools:$SKILL_DIR/scripts${PYTHONPATH:+:$PYTHONPATH}"
export PATCHEVAL_RUNTIME="${PATCHEVAL_RUNTIME:-sandbox_api}"
export PATCHEVAL_SANDBOX_STOP_AFTER="${PATCHEVAL_SANDBOX_STOP_AFTER:-1}"
export PATCH_EVAL_FORCE_REASONING_EFFORT_NONE="${PATCH_EVAL_FORCE_REASONING_EFFORT_NONE:-1}"

COMBINED_ROOT="$ROOT/outputs/$COMBINED_RUN"
REPAIR_OUT="$COMBINED_ROOT/repair_agent"
POSTPROCESS_OUT="$COMBINED_ROOT/postprocess"
PATCH_JSONL="$COMBINED_ROOT/patches_for_sandbox_eval.jsonl"
EVAL_OUT="$COMBINED_ROOT/sandbox_evaluation"
GATE_OUT="$COMBINED_ROOT/subset_gate_analysis.json"

mkdir -p "$COMBINED_ROOT"

echo "wait_retry_start main=$MAIN_RUN retry=$RETRY_RUN combined=$COMBINED_RUN"
start_epoch="$(date +%s)"
while [ ! -f "$ROOT/outputs/$RETRY_RUN/repair_agent/repair_batch_summary.json" ]; do
  now_epoch="$(date +%s)"
  elapsed=$((now_epoch - start_epoch))
  if [ "$elapsed" -gt "$MAX_WAIT_SECONDS" ]; then
    echo "wait_retry_timeout elapsed=$elapsed max=$MAX_WAIT_SECONDS" >&2
    exit 70
  fi
  if [ -d "$ROOT/outputs/$RETRY_RUN/repair_agent/process_logs" ]; then
    count="$(find "$ROOT/outputs/$RETRY_RUN/repair_agent/process_logs" -maxdepth 1 -name '*.json' | wc -l | tr -d ' ')"
  else
    count=0
  fi
  if [ -d "$ROOT/outputs/$RETRY_RUN/repair_agent/candidate_patches" ]; then
    patches="$(find "$ROOT/outputs/$RETRY_RUN/repair_agent/candidate_patches" -maxdepth 1 -name '*.patch' | wc -l | tr -d ' ')"
  else
    patches=0
  fi
  echo "wait_retry_progress elapsed=$elapsed process_logs=$count patches=$patches"
  sleep "$WAIT_INTERVAL_SECONDS"
done
echo "wait_retry_done retry_summary=$ROOT/outputs/$RETRY_RUN/repair_agent/repair_batch_summary.json"

export MAS_MAIN_RUN="$MAIN_RUN"
export MAS_RETRY_RUN="$RETRY_RUN"
export MAS_COMBINED_RUN="$COMBINED_RUN"
export MAS_CVE_LIST="$CVE_LIST"
export MAS_REPAIR_OUT="$REPAIR_OUT"
"$PY" - <<'PY'
import json
import os
import shutil
import time
from pathlib import Path

root = Path.cwd()
main_run = os.environ["MAS_MAIN_RUN"]
retry_run = os.environ["MAS_RETRY_RUN"]
combined_run = os.environ["MAS_COMBINED_RUN"]
repair_out = Path(os.environ["MAS_REPAIR_OUT"])
cve_list = [
    line.strip()
    for line in Path(os.environ["MAS_CVE_LIST"]).read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]

for sub in ["candidate_patches", "repair_plans", "process_logs", "agent_logs"]:
    (repair_out / sub).mkdir(parents=True, exist_ok=True)

sources = {}
unresolved = []
main_zero = []
retry_nonzero = []
retry_zero = []
results = []

def patch_path(run: str, cve: str) -> Path:
    return root / "outputs" / run / "repair_agent" / "candidate_patches" / f"{cve}.patch"

def load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}

for cve in cve_list:
    main_patch = patch_path(main_run, cve)
    retry_patch = patch_path(retry_run, cve)
    selected_run = main_run
    selected_patch = main_patch
    if retry_patch.exists() and retry_patch.stat().st_size > 0:
        selected_run = retry_run
        selected_patch = retry_patch
        retry_nonzero.append(cve)
    elif main_patch.exists() and main_patch.stat().st_size > 0:
        selected_run = main_run
        selected_patch = main_patch
    else:
        if main_patch.exists() and main_patch.stat().st_size == 0:
            main_zero.append(cve)
        if retry_patch.exists() and retry_patch.stat().st_size == 0:
            retry_zero.append(cve)
        unresolved.append(cve)

    out_patch = repair_out / "candidate_patches" / f"{cve}.patch"
    if selected_patch.exists():
        shutil.copy2(selected_patch, out_patch)
    else:
        out_patch.write_text("", encoding="utf-8")

    for sub, suffix, target_suffix in [
        ("repair_plans", ".json", ".json"),
        ("process_logs", ".process.json", ".process.json"),
        ("agent_logs", ".repair_agent.log", ".repair_agent.log"),
    ]:
        src = root / "outputs" / selected_run / "repair_agent" / sub / f"{cve}{suffix}"
        if src.exists():
            shutil.copy2(src, repair_out / sub / f"{cve}{target_suffix}")

    process_log = load_json(repair_out / "process_logs" / f"{cve}.process.json")
    result = dict(process_log) if process_log else {"cve_id": cve, "problem_id": cve}
    result.update({
        "cve_id": cve,
        "combined_source_run": selected_run,
        "combined_patch_chars": out_patch.stat().st_size,
        "is_success": out_patch.stat().st_size > 0,
        "stage": result.get("stage") or "combined",
    })
    results.append(result)
    sources[cve] = {
        "selected_run": selected_run,
        "selected_patch": str(selected_patch),
        "combined_patch": str(out_patch),
        "combined_patch_chars": out_patch.stat().st_size,
    }

summary = {
    "count": len(cve_list),
    "success": sum(1 for item in results if item.get("is_success")),
    "failed": sum(1 for item in results if not item.get("is_success")),
    "duration_seconds": 0,
    "outputs_root": str(repair_out),
    "agent": "opencode-repair-candidate-combined",
    "main_run": main_run,
    "retry_run": retry_run,
    "combined_run": combined_run,
    "results": results,
}
(repair_out / "repair_batch_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
provenance = {
    "created_at_epoch": time.time(),
    "main_run": main_run,
    "retry_run": retry_run,
    "combined_run": combined_run,
    "count": len(cve_list),
    "combined_nonempty": summary["success"],
    "combined_empty": summary["failed"],
    "retry_nonzero_replacements": retry_nonzero,
    "main_zero": main_zero,
    "retry_zero": retry_zero,
    "unresolved": unresolved,
    "sources": sources,
}
(repair_out / "merge_provenance.json").write_text(json.dumps(provenance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps({
    "event": "merge_complete",
    "count": len(cve_list),
    "combined_nonempty": summary["success"],
    "combined_empty": summary["failed"],
    "retry_nonzero_replacements": len(retry_nonzero),
    "unresolved": unresolved,
}, ensure_ascii=False))
PY

echo "postprocess_start combined=$COMBINED_RUN candidate_dir=$REPAIR_OUT/candidate_patches outputs=$POSTPROCESS_OUT"
"$PY" "$ROOT/scripts/run_mas_llm_batch.py" \
  --cve-list "$CVE_LIST" \
  --dataset "$DATASET_PATH" \
  --candidate-patch-dir "$REPAIR_OUT/candidate_patches" \
  --outputs-root "$POSTPROCESS_OUT" \
  --model "$POSTPROCESS_MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --max-workers "$POSTPROCESS_MAX_WORKERS" \
  --llm-timeout-seconds "${LLM_TIMEOUT_SECONDS:-180}" \
  --max-output-tokens "${MAX_OUTPUT_TOKENS:-2048}" \
  --max-file-context-chars "${MAX_FILE_CONTEXT_CHARS:-8000}" \
  --max-total-file-context-chars "${MAX_TOTAL_FILE_CONTEXT_CHARS:-40000}" \
  --context-window-lines "${CONTEXT_WINDOW_LINES:-120}" \
  --resume

export POSTPROCESS_PATCH_DIR="$POSTPROCESS_OUT/patches"
export PATCH_JSONL
export MAS_CVE_LIST="$CVE_LIST"
"$PY" - <<'PY'
import json
import os
from pathlib import Path

cve_list = [
    line.strip()
    for line in Path(os.environ["MAS_CVE_LIST"]).read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]
patch_dir = Path(os.environ["POSTPROCESS_PATCH_DIR"])
rows = []
missing = []
empty = []
for cve in cve_list:
    patch_path = patch_dir / f"{cve}.patch"
    if patch_path.exists():
        patch = patch_path.read_text(encoding="utf-8")
        if not patch.strip():
            empty.append(cve)
    else:
        patch = ""
        missing.append(cve)
    rows.append({"cve": cve, "fix_patch": patch})
out = Path(os.environ["PATCH_JSONL"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
print(json.dumps({"event": "patch_jsonl_written", "patch_jsonl": str(out), "count": len(rows), "missing_patch_count": len(missing), "empty_patch_count": len(empty), "missing_patch_cves": missing, "empty_patch_cves": empty}, ensure_ascii=False))
PY

EXPECTED_COUNT="$(grep -Ev '^\s*(#|$)' "$CVE_LIST" | wc -l | tr -d ' ')"
echo "sandbox_eval_start combined=$COMBINED_RUN patch_file=$PATCH_JSONL output=$EVAL_OUT expected=$EXPECTED_COUNT"
"$PY" "$SANDBOX_EVAL" \
  --patch-file "$PATCH_JSONL" \
  --input-file "$INPUT_FILE" \
  --output-dir "$EVAL_OUT" \
  --expected-count "$EXPECTED_COUNT" \
  --max-workers "$EVAL_MAX_WORKERS" \
  --command-timeout "${EVAL_COMMAND_TIMEOUT:-900}" \
  --start-retries "${EVAL_START_RETRIES:-3}" \
  --start-retry-delay "${EVAL_START_RETRY_DELAY:-30}"

echo "gate_analysis_start output=$GATE_OUT"
"$PY" "$ROOT/scripts/analyze_reflection_subset_gate.py" \
  --summary "$EVAL_OUT/summary.json" \
  --repair-summary "$REPAIR_OUT/repair_batch_summary.json" \
  --postprocess-summary "$POSTPROCESS_OUT/batch_summary.json" \
  --recovery-list "$RECOVERY_LIST" \
  --retention-list "$RETENTION_LIST" \
  --output "$GATE_OUT"

echo "COMBINED_REPAIR_OUTPUTS=$REPAIR_OUT"
echo "POSTPROCESS_OUTPUTS=$POSTPROCESS_OUT"
echo "PATCH_JSONL=$PATCH_JSONL"
echo "SANDBOX_EVAL=$EVAL_OUT"
echo "SUBSET_GATE=$GATE_OUT"
