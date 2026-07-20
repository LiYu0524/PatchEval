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
RUN_NAME="${RUN_NAME:?RUN_NAME is required}"
CVE_LIST="${CVE_LIST:?CVE_LIST is required}"
MODEL="${MODEL:-glm-5.2}"
BASE_URL="${BASE_URL:-http://api.pjlab.org.cn/v1}"
API_KEY_ENV="${API_KEY_ENV:-GLM_API_KEY}"
MAX_WORKERS="${MAX_WORKERS:-6}"
EVAL_MAX_WORKERS="${EVAL_MAX_WORKERS:-6}"
CLEANUP_LOCAL_IMAGE="${CLEANUP_LOCAL_IMAGE:-0}"
CANDIDATE_PATCH_DIR="${CANDIDATE_PATCH_DIR:-$OPENCODE_DIR/outputs/glm52_newkey_all_20260618_131328/patches}"
OUTPUTS_ROOT="$ROOT/outputs/$RUN_NAME"
DATASET_PATH="$ROOT/datasets/${RUN_NAME}.jsonl"
PROCESS_PATH="$ROOT/process_datas/${RUN_NAME}_process.jsonl"
EVAL_OUT="$ROOT/evaluation_results/$RUN_NAME"
mkdir -p "$ROOT/datasets" "$ROOT/process_datas" "$ROOT/evaluation_results" "$ROOT/logs"
export OPENCODE_DATASET="$OPENCODE_DIR/dataset.jsonl"
export MAS_CVE_LIST="$CVE_LIST"
export MAS_DATASET_PATH="$DATASET_PATH"
CLEANUP_ARGS=()
if [ "$CLEANUP_LOCAL_IMAGE" = "1" ]; then
  CLEANUP_ARGS+=(--cleanup-local-image)
fi
"$PY" - <<'__DATASET_SUBSET__'
import json, os
from pathlib import Path
src=Path(os.environ['OPENCODE_DATASET'])
cve_list=[line.strip() for line in Path(os.environ['MAS_CVE_LIST']).read_text().splitlines() if line.strip() and not line.startswith('#')]
need=set(cve_list)
records=[]
seen=set()
for line in src.read_text(encoding='utf-8').splitlines():
    if not line.strip():
        continue
    obj=json.loads(line)
    cve=obj.get('cve_id')
    if cve in need:
        records.append(obj)
        seen.add(cve)
missing=[c for c in cve_list if c not in seen]
if missing:
    raise SystemExit(f'CVE(s) not found in dataset: {missing[:10]} total={len(missing)}')
order={c:i for i,c in enumerate(cve_list)}
records.sort(key=lambda obj: order[obj['cve_id']])
Path(os.environ['MAS_DATASET_PATH']).write_text(''.join(json.dumps(r, ensure_ascii=False)+'\n' for r in records), encoding='utf-8')
print(f'wrote dataset subset {len(records)} -> {os.environ["MAS_DATASET_PATH"]}')
__DATASET_SUBSET__
"$PY" "$ROOT/scripts/run_mas_llm_batch.py" \
  --cve-list "$CVE_LIST" \
  --dataset "$DATASET_PATH" \
  --candidate-patch-dir "$CANDIDATE_PATCH_DIR" \
  --outputs-root "$OUTPUTS_ROOT" \
  --model "$MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --max-workers "$MAX_WORKERS" \
  --llm-timeout-seconds "${LLM_TIMEOUT_SECONDS:-120}" \
  --max-output-tokens "${MAX_OUTPUT_TOKENS:-2048}" \
  --max-file-context-chars "${MAX_FILE_CONTEXT_CHARS:-8000}" \
  --max-total-file-context-chars "${MAX_TOTAL_FILE_CONTEXT_CHARS:-40000}" \
  --context-window-lines "${CONTEXT_WINDOW_LINES:-120}" \
  --resume \
  "${CLEANUP_ARGS[@]}"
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
  --max_workers "$EVAL_MAX_WORKERS"
echo "BATCH_OUTPUTS=$OUTPUTS_ROOT"
echo "BATCH_PROCESS=$PROCESS_PATH"
echo "BATCH_EVAL=$EVAL_OUT"
