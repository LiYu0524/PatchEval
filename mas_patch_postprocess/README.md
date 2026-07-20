# MAS Patch Postprocess Smoke Harness

This folder contains a minimal two-stage MAS repair + patch postprocess harness for PatchEval.

Flow:
1. The first-stage Repair Agent runs OpenCode in the PatchEval work container and writes `/workspace/candidate-cve-fix.patch`.
2. The host saves this as `outputs/<run>/repair_agent/candidate_patches/<CVE>.patch`.
3. A dedicated LLM-only Patch Postprocessor Agent receives only that candidate patch, a deterministic source-only hint, and narrow touched-file context.
4. The postprocessor does not redo knowledge collection, PoC construction, vulnerability reproduction, patch generation, or validation campaigns.
5. The runner applies the postprocessor patch inside the target container and exports the final diff at `/workspace/final-cve-fix.patch`.
6. The host runner saves that diff as `outputs/<run>/postprocess/patches/<CVE>.patch`, which is the fixed filename format consumed by `evaluation/process_data.py`.

Default smoke sample: `CVE-2020-11053`, selected from the previous GLM source-only postprocess Eval Strict success set.
Default model: `glm-5.2` via the OpenAI-compatible PJLab endpoint.

Current guardrail: The runner does not fallback to the deterministic source-only candidate when the LLM output is empty or non-applicable; source-only is used as prompt context and as a filtering reference only.

Complete batch entrypoint:

```bash
RUN_NAME=my_repair_postprocess_run \
CVE_LIST=manifests/glm52_original_apply_fail_83.txt \
bash scripts/run_repair_then_postprocess_batch.sh
```

Postprocess-only entrypoint for existing candidates:

```bash
RUN_NAME=my_postprocess_only_run \
CVE_LIST=manifests/glm52_original_apply_fail_83.txt \
CANDIDATE_PATCH_DIR=/path/to/candidate_patches \
bash scripts/run_batch_eval.sh
```
