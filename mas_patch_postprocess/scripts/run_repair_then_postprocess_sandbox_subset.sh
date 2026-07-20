#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACK_ROOT="$(cd "$ROOT/.." && pwd)"
PY="${PYTHON_BIN:-python3}"
SKILL_DIR="${PJLAB_SANDBOX_SKILL_DIR:-${CODEX_HOME:-$HOME/.codex}/skills/pjlab-sandbox}"
SANDBOX_EVAL="${PATCHEVAL_SANDBOX_EVAL_SCRIPT:-$PACK_ROOT/sandbox_tools/run_patcheval_sandbox_eval.py}"

RUN_NAME="${RUN_NAME:?RUN_NAME is required}"
CVE_LIST="${CVE_LIST:-$ROOT/manifests/reflection_subset/subset_42_recovery24_retention18.txt}"
RECOVERY_LIST="${RECOVERY_LIST:-$ROOT/manifests/reflection_subset/recovery_24_baseline_pass_plan39_fail.txt}"
RETENTION_LIST="${RETENTION_LIST:-$ROOT/manifests/reflection_subset/retention_18_plan39_pass_baseline_fail.txt}"

MODEL="${MODEL:-glm/glm-5.2}"
POSTPROCESS_MODEL="${POSTPROCESS_MODEL:-glm-5.2}"
STRATEGY="${STRATEGY:-repair_agent_candidate}"
BASE_URL="${BASE_URL:-${PATCHEVAL_BASE_URL:-http://api.pjlab.org.cn/v1}}"
API_KEY_ENV="${API_KEY_ENV:-GLM_API_KEY}"
MAX_WORKERS="${MAX_WORKERS:-4}"
REPAIR_MAX_WORKERS="${REPAIR_MAX_WORKERS:-$MAX_WORKERS}"
POSTPROCESS_MAX_WORKERS="${POSTPROCESS_MAX_WORKERS:-$MAX_WORKERS}"
EVAL_MAX_WORKERS="${EVAL_MAX_WORKERS:-$MAX_WORKERS}"
REPAIR_AGENT_TIMEOUT_SECONDS="${REPAIR_AGENT_TIMEOUT_SECONDS:-1800}"

export PATCHEVAL_ROOT="${PATCHEVAL_ROOT:-$PACK_ROOT/patcheval_minimal}"
export PATCHEVAL_OPENCODE_DIR="${PATCHEVAL_OPENCODE_DIR:-$PACK_ROOT/patcheval_minimal}"
export PATCHEVAL_TEMPLATES_DIR="${PATCHEVAL_TEMPLATES_DIR:-$PACK_ROOT/patcheval_minimal/templates}"
export OPENCODE_DATASET="${OPENCODE_DATASET:-$PACK_ROOT/patcheval_minimal/dataset.jsonl}"
export INPUT_FILE="${INPUT_FILE:-$PACK_ROOT/patcheval_minimal/patcheval/datasets/input.json}"
export PYTHONPATH="$PACK_ROOT/patcheval_minimal:$PACK_ROOT/sandbox_tools:$SKILL_DIR/scripts${PYTHONPATH:+:$PYTHONPATH}"
export PATCHEVAL_RUNTIME="${PATCHEVAL_RUNTIME:-sandbox_api}"
export PATCHEVAL_SANDBOX_STOP_AFTER="${PATCHEVAL_SANDBOX_STOP_AFTER:-1}"
export PATCH_EVAL_FORCE_REASONING_EFFORT_NONE="${PATCH_EVAL_FORCE_REASONING_EFFORT_NONE:-1}"

OUTPUTS_ROOT="$ROOT/outputs/$RUN_NAME"
REPAIR_OUT="$OUTPUTS_ROOT/repair_agent"
POSTPROCESS_OUT="$OUTPUTS_ROOT/postprocess"
DATASET_PATH="$ROOT/datasets/${RUN_NAME}.jsonl"
PATCH_JSONL="$OUTPUTS_ROOT/patches_for_sandbox_eval.jsonl"
EVAL_OUT="$OUTPUTS_ROOT/sandbox_evaluation"
GATE_OUT="$OUTPUTS_ROOT/subset_gate_analysis.json"

mkdir -p "$ROOT/datasets" "$ROOT/outputs" "$OUTPUTS_ROOT"

export MAS_CVE_LIST="$CVE_LIST"
export MAS_DATASET_PATH="$DATASET_PATH"
"$PY" - <<'PY'
import json
import os
from pathlib import Path

src = Path(os.environ["OPENCODE_DATASET"])
cve_list = [
    line.strip()
    for line in Path(os.environ["MAS_CVE_LIST"]).read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]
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
Path(os.environ["MAS_DATASET_PATH"]).write_text(
    "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
    encoding="utf-8",
)
print(f"wrote dataset subset {len(records)} -> {os.environ['MAS_DATASET_PATH']}")
PY

echo "repair_start run=$RUN_NAME dataset=$DATASET_PATH outputs=$REPAIR_OUT runtime=$PATCHEVAL_RUNTIME"
"$PY" "$ROOT/scripts/run_repair_agent_batch.py" \
  --dataset "$DATASET_PATH" \
  --outputs-root "$REPAIR_OUT" \
  --strategy "$STRATEGY" \
  --model "$MODEL" \
  --base-url "$BASE_URL" \
  --api-key-env "$API_KEY_ENV" \
  --max-workers "$REPAIR_MAX_WORKERS" \
  --agent-timeout-seconds "$REPAIR_AGENT_TIMEOUT_SECONDS" \
  --resume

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
  --llm-timeout-seconds "${LLM_TIMEOUT_SECONDS:-180}" \
  --max-output-tokens "${MAX_OUTPUT_TOKENS:-2048}" \
  --max-file-context-chars "${MAX_FILE_CONTEXT_CHARS:-8000}" \
  --max-total-file-context-chars "${MAX_TOTAL_FILE_CONTEXT_CHARS:-40000}" \
  --context-window-lines "${CONTEXT_WINDOW_LINES:-120}" \
  --resume

export POSTPROCESS_PATCH_DIR="$POSTPROCESS_OUT/patches"
export PATCH_JSONL="$PATCH_JSONL"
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
for cve in cve_list:
    patch_path = patch_dir / f"{cve}.patch"
    if patch_path.exists():
        patch = patch_path.read_text(encoding="utf-8")
    else:
        patch = ""
        missing.append(cve)
    rows.append({"cve": cve, "fix_patch": patch})
out = Path(os.environ["PATCH_JSONL"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
print(json.dumps({"patch_jsonl": str(out), "count": len(rows), "missing_patch_count": len(missing), "missing_patch_cves": missing}, ensure_ascii=False))
PY

EXPECTED_COUNT="$(grep -Ev '^\s*(#|$)' "$CVE_LIST" | wc -l | tr -d ' ')"
echo "sandbox_eval_start run=$RUN_NAME patch_file=$PATCH_JSONL output=$EVAL_OUT expected=$EXPECTED_COUNT"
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

echo "REPAIR_OUTPUTS=$REPAIR_OUT"
echo "POSTPROCESS_OUTPUTS=$POSTPROCESS_OUT"
echo "PATCH_JSONL=$PATCH_JSONL"
echo "SANDBOX_EVAL=$EVAL_OUT"
echo "SUBSET_GATE=$GATE_OUT"
