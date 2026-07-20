# MAS Repair + Postprocess Harness Package

This is the cleaned code package for the MAS version that keeps the full two-stage flow:

1. repair agent generates `/workspace/candidate-cve-fix.patch`
2. source-only postprocessing harness consumes that candidate patch and exports the final patch
3. PatchEval process/evaluation entrypoints needed to score the final patches

It corresponds to the reported result:

- Strict Pass Rate: `95 / 230 = 41.30%`
- PoC-only Pass Rate: `99 / 230 = 43.04%`

The package intentionally excludes knowledge/testcase/reproduction agents from the later `latestmas` tree.

## Layout

- `mas_patch_postprocess/`
  - `prompts/repair_agent_candidate_prompt.md`: repair-agent candidate output contract.
  - `prompts/llm_postprocess_agent_prompt.md`: LLM-only postprocessor prompt used by the 41.30% source-only harness.
  - `scripts/run_repair_agent_batch.py`: first-stage repair agent runner that writes `candidate_patches/<CVE>.patch`.
  - `scripts/run_repair_then_postprocess_batch.sh`: complete `repair -> postprocess -> process_data -> official eval` wrapper.
  - `scripts/run_mas_llm_smoke.py`: one-CVE postprocess harness.
  - `scripts/run_mas_llm_batch.py`: batch postprocess harness.
  - `scripts/run_smoke_eval.sh`: one-CVE postprocess + process_data + official eval wrapper.
  - `scripts/run_batch_eval.sh`: batch postprocess + process_data + official eval wrapper.
  - `manifests/`: original 83 apply-fail and 147 remaining split lists.
  - `datasets/`: exact JSONL subsets for the two reported shards.
- `patcheval_minimal/`: minimal PatchEval/OpenCode modules, the repair-agent template, and official eval inputs used by the wrappers.
- `provenance/evaluation_results/`: small summary files proving the 41.30% aggregation.

## Excluded

These were deliberately not packaged:

- run outputs, logs, nohup files, process logs, caches, and `__pycache__`
- Docker images and Docker cache
- API keys or `.secrets`
- original first-stage candidate patch outputs; the full wrapper can regenerate candidates
- later `knowledge_agent`, `testcase_agent`, and `reproduction_agent` code

## Run Full Repair + Postprocess

This is the complete process you asked for. It first runs the repair agent, then postprocesses the generated candidates:

```bash
export GLM_API_KEY="<your key>"
export PATCHEVAL_ROOT="/home/liuqingyu/PatchEval"

cd mas_patch_postprocess

RUN_NAME=full_repair_postprocess_applyfail83 \
CVE_LIST=manifests/glm52_original_apply_fail_83.txt \
MAX_WORKERS=10 EVAL_MAX_WORKERS=10 \
bash scripts/run_repair_then_postprocess_batch.sh
```

The output layout is:

```text
outputs/<RUN_NAME>/repair_agent/candidate_patches/<CVE>.patch
outputs/<RUN_NAME>/postprocess/patches/<CVE>.patch
process_datas/<RUN_NAME>_process.jsonl
evaluation_results/<RUN_NAME>/summary.json
```

## Run Only Postprocess Over Existing Candidates

If you only want to reproduce the historical 41.30% source-only postprocess row, use the original candidate patch directory, normally:

```bash
/home/liuqingyu/PatchEval/patcheval/exp_agent/opencode/outputs/glm52_newkey_all_20260618_131328/patches
```

Then run the two historical shards:

From this package root:

```bash
export GLM_API_KEY="<your key>"
export PATCHEVAL_ROOT="/home/liuqingyu/PatchEval"
export CANDIDATE_PATCH_DIR="$PATCHEVAL_ROOT/patcheval/exp_agent/opencode/outputs/glm52_newkey_all_20260618_131328/patches"

cd mas_patch_postprocess

RUN_NAME=mas_glm52_applyfail83_sourceonly_v3_20260625_140810 \
CVE_LIST=manifests/glm52_original_apply_fail_83.txt \
MAX_WORKERS=10 EVAL_MAX_WORKERS=10 \
bash scripts/run_batch_eval.sh

RUN_NAME=mas_glm52_remaining147_sourceonly_v3_20260625_164908 \
CVE_LIST=manifests/glm52_original_remaining_147.txt \
MAX_WORKERS=10 EVAL_MAX_WORKERS=10 \
bash scripts/run_batch_eval.sh
```

If you want to use the bundled minimal PatchEval files instead of an existing checkout, set this from the package root before `cd mas_patch_postprocess`:

```bash
export PACK_ROOT="$(pwd)"
export PATCHEVAL_ROOT="$PACK_ROOT/patcheval_minimal"
export OPENCODE_DIR="$PACK_ROOT/patcheval_minimal"
export PYTHON_BIN="python3"
```

The official eval still requires Docker and the PatchEval images.
