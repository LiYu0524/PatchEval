#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCHEVAL_ROOT="${PATCHEVAL_ROOT:-/home/liuqingyu/PatchEval}"
OPENCODE_DIR="${OPENCODE_DIR:-$PATCHEVAL_ROOT/patcheval/exp_agent/opencode}"
PY="${PYTHON_BIN:-$PATCHEVAL_ROOT/.venv/bin/python}"
RUN_EVALUATION="${RUN_EVALUATION:-$PATCHEVAL_ROOT/patcheval/evaluation/run_evaluation.py}"
export PATCHEVAL_OPENCODE_DIR="$OPENCODE_DIR"
SECRETS="${MAS_SECRETS:-}"
if [ -n "$SECRETS" ] && [ -f "$SECRETS" ]; then
  # shellcheck disable=SC1090
  . "$SECRETS"
fi
CVE_ID="${CVE_ID:-CVE-2020-11053}"
MODEL="${MODEL:-glm-5.2}"
BASE_URL="${BASE_URL:-http://api.pjlab.org.cn/v1}"
API_KEY_ENV="${API_KEY_ENV:-GLM_API_KEY}"
MODEL_SLUG="$(printf '%s' "$MODEL" | tr '/:' '__')"
RUN_NAME="${RUN_NAME:-smoke_${CVE_ID}_${MODEL_SLUG}}"
CANDIDATE_PATCH="${CANDIDATE_PATCH:-$OPENCODE_DIR/outputs/glm52_newkey_all_20260618_131328/patches/${CVE_ID}.patch}"
OUTPUTS_ROOT="$ROOT/outputs/$RUN_NAME"
DATASET_PATH="$ROOT/datasets/${CVE_ID}.jsonl"
PROCESS_PATH="$ROOT/process_datas/${RUN_NAME}_process.jsonl"
EVAL_OUT="$ROOT/evaluation_results/$RUN_NAME"
mkdir -p "$ROOT/datasets" "$ROOT/process_datas" "$ROOT/evaluation_results" "$ROOT/logs"
export OPENCODE_DATASET="$OPENCODE_DIR/dataset.jsonl"
export SMOKE_DATASET_PATH="$DATASET_PATH"
export SMOKE_CVE_ID="$CVE_ID"
"$PY" - <<'__DATASET_ONE__'
import json, os
from pathlib import Path
src=Path(os.environ['OPENCODE_DATASET'])
dst=Path(os.environ['SMOKE_DATASET_PATH'])
cve=os.environ['SMOKE_CVE_ID']
for line in src.read_text(encoding='utf-8').splitlines():
    if not line.strip():
        continue
    obj=json.loads(line)
    if obj.get('cve_id')==cve:
        dst.write_text(json.dumps(obj, ensure_ascii=False)+'\n', encoding='utf-8')
        break
else:
    raise SystemExit(f'CVE not found: {cve}')
__DATASET_ONE__
"$PY" "$ROOT/scripts/run_mas_llm_smoke.py" \
  --cve-id "$CVE_ID" \
  --dataset "$OPENCODE_DIR/dataset.jsonl" \
  --candidate-patch "$CANDIDATE_PATCH" \
  --outputs-root "$OUTPUTS_ROOT" \
  --model "$MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --llm-timeout-seconds "${LLM_TIMEOUT_SECONDS:-120}" \
  --max-output-tokens "${MAX_OUTPUT_TOKENS:-2048}" \
  --max-file-context-chars "${MAX_FILE_CONTEXT_CHARS:-0}" \
  --max-total-file-context-chars "${MAX_TOTAL_FILE_CONTEXT_CHARS:-0}"
cd "$OPENCODE_DIR"
"$PY" evaluation/process_data.py \
  --process_data_path "$PROCESS_PATH" \
  --dataset_path "$DATASET_PATH" \
  --output_dir "$OUTPUTS_ROOT/patches" \
  --test_data_path "$PATCHEVAL_ROOT/patcheval/datasets/input.json"
"$PY" "$RUN_EVALUATION" \
  --output "$EVAL_OUT" \
  --patch_file "$PROCESS_PATH" \
  --input_file "$PATCHEVAL_ROOT/patcheval/datasets/input.json" \
  --max_workers "${EVAL_MAX_WORKERS:-1}"
echo "SMOKE_OUTPUTS=$OUTPUTS_ROOT"
echo "SMOKE_PROCESS=$PROCESS_PATH"
echo "SMOKE_EVAL=$EVAL_OUT"
