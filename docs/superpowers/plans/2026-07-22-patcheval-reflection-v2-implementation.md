# PatchEval Reflection v2.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a compact, evidence-driven PatchEval repair prompt whose primary new behavior is bounded in-session reflection, plus an otherwise identical no-reflection control.

**Architecture:** Both strategies use the existing single OpenCode Repair Agent call and unchanged downstream Postprocessor. They share repository investigation, two-sided oracle, falsifiable hypotheses, and validation contracts; only the reflection strategy may revise a hypothesis after comparing predicted and observed build/security/utility outcomes.

**Tech Stack:** Markdown prompt templates, Python OpenCode runner, pytest, PJLab OpenSandbox.

---

### Task 1: Define Prompt Contracts With Failing Tests

**Files:**
- Modify: `tests/test_repair_agent_planning.py`

- [ ] Add tests that generate both v2.0 strategies and assert shared compact fields, absence of risk-family playbooks and prescriptive defaults, reflection-only attempt records, and web tool permission.
- [ ] Run `/tmp/patcheval-v2-reflection-venv/bin/python -m pytest tests/test_repair_agent_planning.py -q` and confirm failure because the new templates and runner whitelist do not exist.

### Task 2: Implement Control And Reflection Prompts

**Files:**
- Create: `mas_patch_postprocess/prompts/repair_agent_candidate_reflection_v2_0_control.md`
- Create: `mas_patch_postprocess/prompts/repair_agent_candidate_reflection_v2_0.md`
- Create: `patcheval_minimal/templates/repair_agent_candidate_reflection_v2_0_control.md`
- Create: `patcheval_minimal/templates/repair_agent_candidate_reflection_v2_0.md`

- [ ] Write one compact shared prompt contract: local evidence, source-to-sink flow, two-sided oracle, falsifiable hypotheses, pre-edit baseline, and build/security/utility observations.
- [ ] Add only the bounded prediction-mismatch reflection loop to the reflection variant; allow at most two revisions and require every revision to cite new evidence.
- [ ] Verify prompt/template copies are byte-identical and neither contains CVE-specific examples, risk-family playbooks, narrow-first, full-coverage, or reject-first defaults.

### Task 3: Wire Web Access And Make Tests Green

**Files:**
- Modify: `patcheval_minimal/patcheval/opencode_runner.py`
- Modify: `tests/test_repair_agent_planning.py`

- [ ] Add both v2.0 strategy names to the existing web-enabled strategy set.
- [ ] Run the focused tests and confirm all pass.
- [ ] Run `python -m compileall` on modified Python files.

### Task 4: Document Version Lineage And Experiment Protocol

**Files:**
- Create: `docs/patcheval-repair-plan-v2.0-reflection.md`
- Modify outside repository: `/Users/liyu/Documents/AILab/docs/patcheval-repair-plan-v1.9.4-design.md`
- Create outside repository: `/Users/liyu/Documents/AILab/docs/patcheval-repair-plan-v2.0-reflection.md`

- [ ] Document that v2.0 integrates the v1.9.1 evidence/oracle skeleton, does not inherit v1.9.3 rules, and does not overwrite the earlier refined-plan v2.0 artifact.
- [ ] Explain exact inputs, outputs, JSON schema, LLM call count, reflection state transition, unchanged postprocessor, and OpenSandbox evaluation.
- [ ] Compress the v1.9.4 design into an archived non-adopted proposal with its observed risks and a pointer to v2.0.

### Task 5: Verify, Commit, Push, And Launch Subset42

**Files:**
- Verify all files above.

- [ ] Run focused pytest, compileall, prompt equality checks, and forbidden-pattern scans.
- [ ] Commit only v2.0 branch files and push `repair-plan-v2.0-reflection` to GitHub.
- [ ] Copy the branch to the remote OpenSandbox orchestration root without exposing secrets.
- [ ] Run the no-reflection control and reflection strategy as separate 42-worker subset42 batches with identical endpoint/model/timeouts.
- [ ] Retry only empty/error cases at low concurrency, merge nonempty retries, and report final scores only from `sandbox_evaluation/summary.json`.
