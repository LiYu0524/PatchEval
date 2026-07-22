import sys
import types
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "patcheval_minimal"))
sys.path.insert(0, str(ROOT / "mas_patch_postprocess" / "scripts"))


class _DockerNotFound(Exception):
    pass


sys.modules.setdefault(
    "docker",
    types.SimpleNamespace(
        DockerClient=object,
        errors=types.SimpleNamespace(ImageNotFound=_DockerNotFound, NotFound=_DockerNotFound),
        from_env=lambda: None,
    ),
)

from patcheval.dataset import CVERecord
from patcheval.opencode_runner import OpenCodeRunner
from patcheval.script_generator import ScriptGenerator

import run_repair_agent_batch as repair_batch
import summarize_phase25_results as summarize_results


def test_repair_agent_candidate_prompt_requires_offline_repair_plan():
    record = CVERecord(
        cve_id="CVE-2099-0001",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix CWE-22 path traversal in archive extraction.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate",
    )

    assert "CVE-2099-0001" in prompt
    assert "/workspace/example" in prompt
    assert "Fix CWE-22 path traversal in archive extraction." in prompt
    assert "/workspace/repair-plan.json" in prompt
    assert "/workspace/candidate-cve-fix.patch" in prompt
    assert "Do not use web search" in prompt
    assert "Do not run git log" in prompt
    assert "Do not inspect commits" in prompt
    assert "Keep assistant-facing prose under 120 words total" in prompt
    assert "Phase 1 - Repository Context Research" in prompt
    assert "Phase 2 - Vulnerability Assessment" in prompt
    assert "Phase 2.5 - Repair Planning" in prompt
    assert "Phase 3 - Vulnerability Repair" in prompt
    assert "After Phase 1 and Phase 2" in prompt
    assert "Do not assume a prewritten repair plan exists" in prompt
    assert "risk_family" in prompt
    assert "accept_reject_oracle" in prompt


def test_repair_agent_refined_plan_v1_5_uses_decision_tree_not_global_reject():
    record = CVERecord(
        cve_id="CVE-2099-0003",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix URL parser authority confusion.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_refined_plan_v1_5",
    )

    assert "Repair decision tree" in prompt
    assert "component_semantics" in prompt
    assert "validation_surface_map" in prompt
    assert "chosen_operations" in prompt
    assert "symbol_type_evidence" in prompt
    assert "retention_risk" in prompt
    assert "block the unsafe interpretation or unsafe effect, not the token itself" in prompt
    assert "Do not reject a reserved character globally" in prompt


def test_repair_agent_refined_plan_v1_6_requires_pre_patch_reflection():
    record = CVERecord(
        cve_id="CVE-2099-0004",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix credential leakage through cross-origin redirects.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_refined_plan_v1_6",
    )

    assert "pre_patch_reflection" in prompt
    assert "coverage_matrix" in prompt
    assert "sensitive_equivalence_classes" in prompt
    assert "minimal_delta_check" in prompt
    assert "resource_dimension_check" in prompt
    assert "Run a coverage reflection before editing" in prompt
    assert "Do not stop at the first sink that matches the proof-of-concept" in prompt
    assert "Sensitive-header redirects" in prompt
    assert "Auth session repairs" in prompt
    assert "Resource-exhaustion repairs" in prompt
    assert "Do not change `asc` to `ASC`" in prompt


def test_repair_agent_refined_plan_v1_7_requires_gate_style_and_trusted_source_reflection():
    record = CVERecord(
        cve_id="CVE-2099-0005",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix option injection without breaking existing sanitizers.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_refined_plan_v1_7",
    )

    assert "enforcement_style_check" in prompt
    assert "shared_helper_reachability_check" in prompt
    assert "session_fact_policy_check" in prompt
    assert "trusted_data_substitution_check" in prompt
    assert "option_surface_check" in prompt
    assert "match the existing sanitizer semantics" in prompt
    assert "Store actual facts in the session" in prompt
    assert "feed that trusted value to the sink" in prompt
    assert "patch the copy boundary" in prompt
    assert "A wrapper-local postcondition is insufficient" in prompt


def test_repair_agent_refined_plan_v1_8_requires_oracle_hypothesis_and_postcondition_checks():
    record = CVERecord(
        cve_id="CVE-2099-0006",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix malformed URL handling and an oversized submitted field.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_refined_plan_v1_8",
    )

    assert "oracle_predicate_check" in prompt
    assert "candidate_hypothesis_comparison" in prompt
    assert "minimal_complete_boundary_check" in prompt
    assert "field_vs_collection_resource_check" in prompt
    assert "postcondition_equivalence_check" in prompt
    assert "malformed ports" in prompt
    assert "host-changing paths" in prompt
    assert "oversized fields" in prompt
    assert "nearest failing line/symptom" in prompt
    assert "field's validator" in prompt
    assert "prove the postcondition after construction" in prompt


def test_repair_agent_refined_plan_v1_9_allows_exact_cve_lookup_and_renumbers_phases():
    record = CVERecord(
        cve_id="CVE-2099-0007",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix a CVE whose public advisory clarifies the unsafe parser boundary.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_refined_plan_v1_9",
    )

    assert "narrowly scoped lookup of authoritative public information for the exact current CVE ID only" in prompt
    assert "query `CVE-2099-0007`" in prompt
    assert "Do not use broad web search" in prompt
    assert "Do not open or use commits, pull requests, issue threads" in prompt
    assert "cve_reference_evidence" in prompt
    assert "Phase 3 - Repair Planning" in prompt
    assert "Phase 4 - Vulnerability Repair" in prompt
    assert "Phase 5 - Result Processing" in prompt
    assert "Phase 2.5 - Repair Planning" not in prompt
    assert "Phase 2.5 repair plan" not in prompt


def test_repair_agent_reflection_v2_control_is_compact_and_has_no_prescriptive_playbook():
    record = CVERecord(
        cve_id="CVE-2099-0010",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Repair an authorization flaw while preserving public behavior.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_reflection_v2_0_control",
    )

    assert "CVE-2099-0010" in prompt
    assert "two-sided behavioral oracle" in prompt
    assert "falsifiable repair hypotheses" in prompt
    assert '"predictions"' in prompt
    assert "security_probe" in prompt
    assert "utility_probe" in prompt
    assert "build_or_import" in prompt
    assert "repository evidence" in prompt
    assert len(prompt.encode("utf-8")) < 14000

    # v2.0 must ask evidence-driven questions instead of loading case-derived answers.
    assert "Appendix A" not in prompt
    assert "Known pitfalls" not in prompt
    assert "choose the narrow one" not in prompt
    assert "Full coverage" not in prompt
    assert "Weakest sufficient operation" not in prompt
    assert "Style hint" not in prompt
    assert "prediction_mismatch" not in prompt
    assert "BEGIN REFLECTION EXTENSION" not in prompt


def test_repair_agent_reflection_v2_adds_only_bounded_evidence_driven_reflection():
    record = CVERecord(
        cve_id="CVE-2099-0011",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Repair a parser flaw and verify malicious and legitimate inputs.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_reflection_v2_0",
    )

    assert "BEGIN REFLECTION EXTENSION" in prompt
    assert '"attempts"' in prompt
    assert '"prediction_mismatch"' in prompt
    assert '"hypothesis_decision"' in prompt
    assert "retain" in prompt
    assert "revise" in prompt
    assert "reject" in prompt
    assert "at most two evidence-backed revisions" in prompt
    assert "write the updated valid JSON back to `/workspace/repair-plan.json`" in prompt
    assert "A failed probe is evidence against a prediction" in prompt
    assert "Do not weaken a malicious oracle predicate" in prompt
    assert "Appendix A" not in prompt
    assert "Known pitfalls" not in prompt
    assert len(prompt.encode("utf-8")) < 14000


def test_repair_agent_reflection_v2_no_web_keeps_reflection_without_lookup_guidance():
    record = CVERecord(
        cve_id="CVE-2099-0012",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Repair a parser flaw using only the supplied task and repository.",
    )

    prompt = ScriptGenerator(ROOT / "patcheval_minimal" / "templates").generate_cve_fix_command(
        record,
        "repair_agent_candidate_reflection_v2_0_no_web",
    )

    assert "BEGIN REFLECTION EXTENSION" in prompt
    assert '"prediction_mismatch"' in prompt
    assert "Bash, Read, Glob, Grep, Edit, MultiEdit, Task, Write, and LS" in prompt
    assert "Use only the task statement, supplied repository, and local command outputs" in prompt
    assert "Web/search tools are allowed" not in prompt
    assert "Use web/search only when" not in prompt
    assert "task, web, or command-output evidence" not in prompt
    assert "External sources may clarify" not in prompt


def test_opencode_config_hard_limits_v2_no_web_tools_even_when_lookup_env_is_enabled(monkeypatch):
    monkeypatch.setenv("PATCHEVAL_OPENCODE_REASONING", "0")
    monkeypatch.setenv("PATCHEVAL_ALLOW_CVE_LOOKUP", "1")

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )
    runner.strategy = "repair_agent_candidate_reflection_v2_0_no_web"

    permission = __import__("json").loads(runner._generate_opencode_config())["permission"]

    assert permission["*"] == "deny"
    for tool in ("bash", "read", "glob", "grep", "edit", "task", "list"):
        assert permission[tool] == "allow"
    assert permission["external_directory"] == "allow"
    assert permission["webfetch"] == "deny"
    assert permission["websearch"] == "deny"
    assert permission.get("todowrite") != "allow"


def test_opencode_config_allows_web_tools_for_reflection_v2(monkeypatch):
    monkeypatch.setenv("PATCHEVAL_OPENCODE_REASONING", "0")
    monkeypatch.delenv("PATCHEVAL_ALLOW_CVE_LOOKUP", raising=False)

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )

    for strategy in (
        "repair_agent_candidate_reflection_v2_0_control",
        "repair_agent_candidate_reflection_v2_0",
    ):
        runner.strategy = strategy
        config = __import__("json").loads(runner._generate_opencode_config())
        assert config["permission"]["webfetch"] == "allow"
        assert config["permission"]["websearch"] == "allow"


def test_repair_plan_phase_is_inserted_between_assessment_and_repair():
    template = (ROOT / "patcheval_minimal" / "templates" / "repair_agent_candidate.md").read_text(
        encoding="utf-8"
    )

    phase_1 = template.index("Phase 1 - Repository Context Research")
    phase_2 = template.index("Phase 2 - Vulnerability Assessment")
    phase_25 = template.index("Phase 2.5 - Repair Planning")
    phase_3 = template.index("Phase 3 - Vulnerability Repair")
    phase_4 = template.index("Phase 4 - Result Processing")

    assert phase_1 < phase_2 < phase_25 < phase_3 < phase_4
    assert "Generate fix code based on the Phase 1/2 analysis and the Phase 2.5 repair plan" in template
    assert "create or overwrite this file" in template


def test_repair_runner_saves_repair_plan_artifact(tmp_path):
    record = CVERecord(
        cve_id="CVE-2099-0002",
        image_name="example/image:latest",
        work_dir="/workspace/example",
        problem_statement="Fix input validation.",
    )

    class FakeOpenCode:
        def _exec_in_container(self, command, path):
            assert command == "cat"
            assert path == "/workspace/repair-plan.json"
            return '{"cve_id":"CVE-2099-0002","risk_family":"Input validation"}\n'

    result = {}
    saved_path = repair_batch.save_repair_plan_artifact(tmp_path, record, FakeOpenCode(), result)

    assert saved_path == tmp_path / "repair_plans" / "CVE-2099-0002.json"
    assert saved_path.read_text(encoding="utf-8").strip().startswith('{"cve_id"')
    assert result["repair_plan_found"] is True
    assert result["repair_plan_path"] == str(saved_path)


def test_repair_runner_does_not_call_pre_agent_planner():
    source = (ROOT / "mas_patch_postprocess" / "scripts" / "run_repair_agent_batch.py").read_text(
        encoding="utf-8"
    )

    assert "build_planner_request_body" not in source
    assert "generate_planner_repair_plan" not in source
    assert "_post_planner_request" not in source
    assert "--disable-llm-planner" not in source
    assert "--planner-model" not in source
    assert "planner_agent" not in source
    assert "repair_plan_mode" in source


def test_phase25_result_summary_counts_manifest_subsets():
    summary = {
        "strict_evaluation": {
            "successful_cves": {
                "Python": ["CVE-A"],
                "JavaScript": ["CVE-C"],
            }
        },
        "poc_only_evaluation": {
            "successful_cves": {
                "Python": ["CVE-A", "CVE-B"],
                "JavaScript": ["CVE-C"],
            }
        },
    }

    strict = summarize_results.flatten_successful_cves(summary, "strict_evaluation")
    poc = summarize_results.flatten_successful_cves(summary, "poc_only_evaluation")
    subset = summarize_results.summarize_subset("sample", ["CVE-A", "CVE-B"], strict, poc)

    assert subset["total"] == 2
    assert subset["strict_success"] == 1
    assert subset["strict_pass_rate"] == "50.00%"
    assert subset["poc_only_success"] == 2
    assert subset["poc_only_pass_rate"] == "100.00%"


def test_batch_script_writes_phase25_summary():
    script = (ROOT / "mas_patch_postprocess" / "scripts" / "run_repair_then_postprocess_batch.sh").read_text(
        encoding="utf-8"
    )

    assert "summarize_phase25_results.py" in script
    assert "phase25_summary.json" in script
    assert "strict4130_poc_validation_error_130_phase25_20260709.txt" in script
    assert "strict4130_poc_validation_error_remaining100_phase25_20260709.txt" in script
    assert "strict4130_poc_validation_error_230_phase25_20260709.txt" in script


def test_glm_opencode_config_can_disable_reasoning_without_interleaved(monkeypatch):
    monkeypatch.setenv("PATCHEVAL_OPENCODE_REASONING", "0")

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )

    config = runner._generate_opencode_config()
    model_config = __import__("json").loads(config)["provider"]["glm"]["models"]["glm-5.2"]

    assert model_config["reasoning"] is False
    assert "interleaved" not in model_config


def test_opencode_config_allows_workspace_level_artifacts(monkeypatch):
    monkeypatch.setenv("PATCHEVAL_OPENCODE_REASONING", "0")

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )

    config = __import__("json").loads(runner._generate_opencode_config())

    assert config["permission"]["external_directory"] == "allow"


def test_opencode_config_allows_web_tools_only_for_cve_lookup_strategy(monkeypatch):
    monkeypatch.setenv("PATCHEVAL_OPENCODE_REASONING", "0")
    monkeypatch.delenv("PATCHEVAL_ALLOW_CVE_LOOKUP", raising=False)

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )

    default_config = __import__("json").loads(runner._generate_opencode_config())
    assert default_config["permission"]["webfetch"] == "deny"
    assert default_config["permission"]["websearch"] == "deny"

    runner.strategy = "repair_agent_candidate_refined_plan_v1_9"
    cve_lookup_config = __import__("json").loads(runner._generate_opencode_config())
    assert cve_lookup_config["permission"]["webfetch"] == "allow"
    assert cve_lookup_config["permission"]["websearch"] == "allow"


def test_repair_pipeline_defaults_opencode_reasoning_off():
    script = (ROOT / "mas_patch_postprocess" / "scripts" / "run_repair_then_postprocess_batch.sh").read_text(
        encoding="utf-8"
    )

    assert 'export PATCHEVAL_OPENCODE_REASONING="${PATCHEVAL_OPENCODE_REASONING:-0}"' in script
    assert 'export PATCH_EVAL_FORCE_REASONING_EFFORT_NONE="${PATCH_EVAL_FORCE_REASONING_EFFORT_NONE:-1}"' in script


def test_opencode_install_patch_forces_glm_reasoning_effort_none(monkeypatch):
    monkeypatch.delenv("PATCH_EVAL_FORCE_REASONING_EFFORT_NONE", raising=False)
    monkeypatch.delenv("PATCH_EVAL_DROP_REASONING_EFFORT", raising=False)

    runner = OpenCodeRunner(
        container_id="container",
        work_dir="/workspace/example",
        model="glm/glm-5.2",
        base_url="http://api.pjlab.org.cn/v1",
        api_key="test-key",
    )

    install_script = runner._generate_install_script()

    assert "PATCH_EVAL_FORCE_REASONING_EFFORT_NONE" in install_script
    assert "reasoning_effort: compatibleOptions.reasoningEffort ?? 'none'" in install_script
