#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACK_ROOT="$(cd "$ROOT/.." && pwd)"
PATCHEVAL_ROOT="${PATCHEVAL_ROOT:-/home/liuqingyu/PatchEval}"
OPENCODE_DIR="${OPENCODE_DIR:-$PATCHEVAL_ROOT/patcheval/exp_agent/opencode}"
PY="${PYTHON_BIN:-$PATCHEVAL_ROOT/.venv/bin/python}"
RUN_EVALUATION="${RUN_EVALUATION:-$PATCHEVAL_ROOT/patcheval/evaluation/run_evaluation.py}"
INPUT_FILE="${INPUT_FILE:-$PATCHEVAL_ROOT/patcheval/datasets/input.json}"
TEST_DATA_PATH="${TEST_DATA_PATH:-$INPUT_FILE}"

export PATCHEVAL_OPENCODE_DIR="$OPENCODE_DIR"
export PATCHEVAL_TEMPLATES_DIR="${PATCHEVAL_TEMPLATES_DIR:-$PACK_ROOT/patcheval_minimal/templates}"
export PATCHEVAL_OPENCODE_REASONING="${PATCHEVAL_OPENCODE_REASONING:-0}"
export PATCH_EVAL_FORCE_REASONING_EFFORT_NONE="${PATCH_EVAL_FORCE_REASONING_EFFORT_NONE:-1}"

SECRETS="${MAS_SECRETS:-}"
if [ -n "$SECRETS" ] && [ -f "$SECRETS" ]; then
  # shellcheck disable=SC1090
  . "$SECRETS"
fi

RUN_NAME="${RUN_NAME:?RUN_NAME is required}"
CVE_LIST="${CVE_LIST:?CVE_LIST is required}"
STRATEGY="${STRATEGY:-repair_agent_candidate}"
MODEL="${MODEL:-glm/glm-5.2}"
POSTPROCESS_MODEL="${POSTPROCESS_MODEL:-glm-5.2}"
BASE_URL="${BASE_URL:-http://api.pjlab.org.cn/v1}"
API_KEY_ENV="${API_KEY_ENV:-GLM_API_KEY}"
MAX_WORKERS="${MAX_WORKERS:-6}"
REPAIR_MAX_WORKERS="${REPAIR_MAX_WORKERS:-$MAX_WORKERS}"
POSTPROCESS_MAX_WORKERS="${POSTPROCESS_MAX_WORKERS:-$MAX_WORKERS}"
EVAL_MAX_WORKERS="${EVAL_MAX_WORKERS:-6}"
REPAIR_AGENT_TIMEOUT_SECONDS="${REPAIR_AGENT_TIMEOUT_SECONDS:-1800}"
CLEANUP_LOCAL_IMAGE="${CLEANUP_LOCAL_IMAGE:-0}"

OUTPUTS_ROOT="$ROOT/outputs/$RUN_NAME"
REPAIR_OUT="$OUTPUTS_ROOT/repair_agent"
POSTPROCESS_OUT="$OUTPUTS_ROOT/postprocess"
DATASET_PATH="$ROOT/datasets/${RUN_NAME}.jsonl"
PROCESS_PATH="$ROOT/process_datas/${RUN_NAME}_process.jsonl"
EVAL_OUT="$ROOT/evaluation_results/$RUN_NAME"

mkdir -p "$ROOT/datasets" "$ROOT/process_datas" "$ROOT/evaluation_results" "$ROOT/logs" "$OUTPUTS_ROOT"

export OPENCODE_DATASET="${OPENCODE_DATASET:-$OPENCODE_DIR/dataset.jsonl}"
export MAS_CVE_LIST="$CVE_LIST"
export MAS_DATASET_PATH="$DATASET_PATH"

"$PY" - <<'__DATASET_SUBSET__'
import json
import os
from pathlib import Path

src = Path(os.environ["OPENCODE_DATASET"])
cve_list = [line.strip() for line in Path(os.environ["MAS_CVE_LIST"]).read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
need = set(cve_list)
records = []
seen = set()
for line in src.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    obj = json.loads(line)
    cve = obj.get("cve_id")
    if cve in need:
        records.append(obj)
        seen.add(cve)
missing = [cve for cve in cve_list if cve not in seen]
if missing:
    raise SystemExit(f"CVE(s) not found in dataset: {missing[:10]} total={len(missing)}")
order = {cve: idx for idx, cve in enumerate(cve_list)}
records.sort(key=lambda obj: order[obj["cve_id"]])
Path(os.environ["MAS_DATASET_PATH"]).write_text("".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records), encoding="utf-8")
print(f"wrote dataset subset {len(records)} -> {os.environ['MAS_DATASET_PATH']}")
__DATASET_SUBSET__

CLEANUP_ARGS=()
if [ "$CLEANUP_LOCAL_IMAGE" = "1" ]; then
  CLEANUP_ARGS+=(--cleanup-local-image)
fi

echo "repair_start run=$RUN_NAME dataset=$DATASET_PATH outputs=$REPAIR_OUT"
"$PY" "$ROOT/scripts/run_repair_agent_batch.py" \
  --dataset "$DATASET_PATH" \
  --outputs-root "$REPAIR_OUT" \
  --strategy "$STRATEGY" \
  --model "$MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --max-workers "$REPAIR_MAX_WORKERS" \
  --agent-timeout-seconds "$REPAIR_AGENT_TIMEOUT_SECONDS" \
  --resume \
  "${CLEANUP_ARGS[@]}"

echo "postprocess_start run=$RUN_NAME candidate_dir=$REPAIR_OUT/candidate_patches outputs=$POSTPROCESS_OUT"
"$PY" "$ROOT/scripts/run_mas_llm_batch.py" \
  --cve-list "$CVE_LIST" \
  --dataset "$DATASET_PATH" \
  --candidate-patch-dir "$REPAIR_OUT/candidate_patches" \
  --outputs-root "$POSTPROCESS_OUT" \
  --model "$POSTPROCESS_MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --max-workers "$POSTPROCESS_MAX_WORKERS" \
  --llm-timeout-seconds "${LLM_TIMEOUT_SECONDS:-120}" \
  --max-output-tokens "${MAX_OUTPUT_TOKENS:-2048}" \
  --max-file-context-chars "${MAX_FILE_CONTEXT_CHARS:-8000}" \
  --max-total-file-context-chars "${MAX_TOTAL_FILE_CONTEXT_CHARS:-40000}" \
  --context-window-lines "${CONTEXT_WINDOW_LINES:-120}" \
  --resume \
  "${CLEANUP_ARGS[@]}"

echo "process_data_start process=$PROCESS_PATH"
cd "$OPENCODE_DIR"
"$PY" evaluation/process_data.py \
  --process_data_path "$PROCESS_PATH" \
  --dataset_path "$DATASET_PATH" \
  --output_dir "$POSTPROCESS_OUT/patches" \
  --test_data_path "$TEST_DATA_PATH"

echo "eval_start output=$EVAL_OUT"
"$PY" "$RUN_EVALUATION" \
  --output "$EVAL_OUT" \
  --patch_file "$PROCESS_PATH" \
  --input_file "$INPUT_FILE" \
  --max_workers "$EVAL_MAX_WORKERS"

if [ -f "$ROOT/scripts/summarize_phase25_results.py" ] && [ -f "$EVAL_OUT/summary.json" ]; then
  SUMMARY_SUBSET_ARGS=()
  for spec in \
    "glm52_original_apply_fail_83=$ROOT/manifests/glm52_original_apply_fail_83.txt" \
    "glm52_original_remaining_147=$ROOT/manifests/glm52_original_remaining_147.txt" \
    "glm52_original_230=$ROOT/manifests/glm52_original_230.txt" \
    "phase25_130=$ROOT/manifests/strict4130_poc_validation_error_130_phase25_20260709.txt" \
    "phase25_remaining100=$ROOT/manifests/strict4130_poc_validation_error_remaining100_phase25_20260709.txt" \
    "phase25_230=$ROOT/manifests/strict4130_poc_validation_error_230_phase25_20260709.txt"
  do
    subset_path="${spec#*=}"
    if [ -f "$subset_path" ]; then
      SUMMARY_SUBSET_ARGS+=(--subset "$spec")
    fi
  done

  "$PY" "$ROOT/scripts/summarize_phase25_results.py" \
    --eval-dir "$EVAL_OUT" \
    --repair-output-dir "$REPAIR_OUT" \
    --postprocess-output-dir "$POSTPROCESS_OUT" \
    "${SUMMARY_SUBSET_ARGS[@]}" \
    --output-json "$OUTPUTS_ROOT/phase25_summary.json" \
    --output-md "$OUTPUTS_ROOT/phase25_summary.md"
fi

echo "REPAIR_OUTPUTS=$REPAIR_OUT"
echo "POSTPROCESS_OUTPUTS=$POSTPROCESS_OUT"
echo "BATCH_PROCESS=$PROCESS_PATH"
echo "BATCH_EVAL=$EVAL_OUT"
