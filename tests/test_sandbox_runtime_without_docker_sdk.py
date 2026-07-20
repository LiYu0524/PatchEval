from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path


def test_repair_batch_imports_without_docker_sdk_for_sandbox_runtime(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    script = root / "mas_patch_postprocess" / "scripts" / "run_repair_agent_batch.py"
    fake_opencode = tmp_path / "fake_opencode"
    fake_pkg = fake_opencode / "patcheval"
    fake_pkg.mkdir(parents=True, exist_ok=True)
    (fake_pkg / "__init__.py").write_text(
        "import docker\n",
        encoding="utf-8",
    )
    code = textwrap.dedent(
        f"""
        import importlib.abc
        import json
        import os
        import runpy
        import sys

        class BlockDocker(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "docker" or fullname.startswith("docker."):
                    raise ImportError("blocked docker sdk")
                return None

        os.environ["PATCHEVAL_RUNTIME"] = "sandbox_api"
        os.environ["PATCHEVAL_OPENCODE_DIR"] = {str(fake_opencode)!r}
        sys.meta_path.insert(0, BlockDocker())
        try:
            runpy.run_path({str(script)!r}, run_name="__patcheval_import_probe__")
        except ImportError as exc:
            raise SystemExit(f"unexpected import failure: {{exc}}")
        print(json.dumps(sys.path[:3]))
        """
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{root / 'patcheval_minimal'}{os.pathsep}{env.get('PYTHONPATH', '')}"
    result = subprocess.run([sys.executable, "-c", code], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr + result.stdout


def test_mas_llm_smoke_imports_without_docker_sdk_for_sandbox_runtime(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    script = root / "mas_patch_postprocess" / "scripts" / "run_mas_llm_smoke.py"
    fake_opencode = tmp_path / "fake_opencode"
    fake_pkg = fake_opencode / "patcheval"
    fake_pkg.mkdir(parents=True, exist_ok=True)
    (fake_pkg / "__init__.py").write_text(
        "import docker\n",
        encoding="utf-8",
    )
    code = textwrap.dedent(
        f"""
        import importlib.abc
        import json
        import os
        import runpy
        import sys

        class BlockDocker(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "docker" or fullname.startswith("docker."):
                    raise ImportError("blocked docker sdk")
                return None

        os.environ["PATCHEVAL_RUNTIME"] = "sandbox_api"
        os.environ["PATCHEVAL_OPENCODE_DIR"] = {str(fake_opencode)!r}
        sys.meta_path.insert(0, BlockDocker())
        try:
            runpy.run_path({str(script)!r}, run_name="__patcheval_import_probe__")
        except ImportError as exc:
            raise SystemExit(f"unexpected import failure: {{exc}}")
        print(json.dumps(sys.path[:3]))
        """
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{root / 'patcheval_minimal'}{os.pathsep}{env.get('PYTHONPATH', '')}"
    result = subprocess.run([sys.executable, "-c", code], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr + result.stdout
