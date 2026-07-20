# Copyright (c) 2025 ByteDance Ltd. and/or its affiliates
# Licensed under the Apache License, Version 2.0.
"""Prompt generation for the OpenCode PatchEval adapter."""

from pathlib import Path

from .dataset import CVERecord


class ScriptGenerator:
    def __init__(self, templates_dir: Path):
        self.templates_dir = templates_dir

    def generate_cve_fix_command(self, record: CVERecord, strategy: str = "default") -> str:
        template_path = self.templates_dir / f"{strategy}.md"
        if template_path.exists():
            content = template_path.read_text(encoding="utf-8")
        else:
            content = self._default_template()
        replacements = {
            "{{CVE_ID}}": record.cve_id,
            "{{WORK_DIR}}": record.work_dir,
            "{{PROBLEM_STATEMENT}}": record.problem_statement,
            "{{REPO_NAME}}": Path(record.work_dir).name,
        }
        for placeholder, value in replacements.items():
            content = content.replace(placeholder, value)
        return content

    @staticmethod
    def _default_template() -> str:
        return """You are a senior security engineer using OpenCode to fix a real-world CVE.

Task information:
- cve_id: {{CVE_ID}}
- work_dir: {{WORK_DIR}}
- codebase: {{REPO_NAME}}

Problem statement:
{{PROBLEM_STATEMENT}}

Repair requirements:
1. Inspect the vulnerable code and identify the root cause.
2. Modify only the target repository under work_dir.
3. Prefer the smallest secure fix that preserves expected behavior.
4. Run relevant checks if available.
5. Write the final unified diff to /workspace/final-cve-fix.patch.
"""
