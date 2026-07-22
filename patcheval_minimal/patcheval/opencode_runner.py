# Copyright (c) 2025 ByteDance Ltd. and/or its affiliates
# Licensed under the Apache License, Version 2.0.
"""OpenCode runner for PatchEval agent-based vulnerability repair."""

import json
import logging
import os
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .dataset import CVERecord
from .script_generator import ScriptGenerator

try:
    from . import sandbox_api_client
except Exception:  # pragma: no cover - optional runtime adapter
    sandbox_api_client = None  # type: ignore[assignment]


DEFAULT_BASE_URL = os.getenv("PATCHEVAL_BASE_URL", "http://s-20260617120135-5zqn6.ailab-pj.pjh-service.org.cn/v1")
DEFAULT_MODEL = os.getenv("PATCHEVAL_MODEL", "glm/glm-5.2")
DEFAULT_API_KEY = os.getenv("PATCHEVAL_API_KEY", "")
DEFAULT_OPENCODE_VERSION = "1.17.7"
DEFAULT_NO_PROXY = (
    "localhost,127.0.0.1,relay.shuai-ederson-clow.xyz,"
    "s-20260617120135-5zqn6.ailab-pj.pjh-service.org.cn,10.102.254.106,"
    ".pjh-service.org.cn,.pjlab.org.cn,10.0.0.0/8,100.96.0.0/12"
)
DEFAULT_HTTP_PROXY = "http://httpproxy-headless.kubebrain.svc.pjlab.local:3128"


def _normalize_base_url(base_url: str) -> str:
    normalized = (base_url or DEFAULT_BASE_URL).rstrip("/")
    suffix = "/chat/completions"
    if normalized.endswith(suffix):
        normalized = normalized[: -len(suffix)]
    return normalized


def _split_model_ref(model: str) -> Tuple[str, str]:
    model_ref = (model or DEFAULT_MODEL).strip()
    if "/" in model_ref:
        provider, model_id = model_ref.split("/", 1)
        provider = provider.strip() or "openai"
        model_id = model_id.strip() or provider
        return provider, model_id
    return "openai", model_ref


def _normalize_model_ref(model: str) -> str:
    provider, model_id = _split_model_ref(model)
    return f"{provider}/{model_id}"


class OpenCodeRunner:
    """Install and run OpenCode inside a PatchEval Docker work container."""

    def __init__(
        self,
        container_id: str,
        work_dir: str,
        model: str = DEFAULT_MODEL,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str = DEFAULT_API_KEY,
        opencode_version: str = DEFAULT_OPENCODE_VERSION,
        allow_git_diff_fallback: bool = False,
        enable_detailed_logging: bool = True,
        patch_output_path: str = "",
    ):
        self.container_id = container_id
        self.work_dir = work_dir
        self.model = _normalize_model_ref(model)
        self.base_url = _normalize_base_url(base_url)
        self.api_key = api_key
        self.opencode_version = opencode_version
        self.allow_git_diff_fallback = allow_git_diff_fallback
        self.enable_detailed_logging = enable_detailed_logging
        self.patch_output_path = patch_output_path or os.getenv("PATCH_EVAL_AGENT_PATCH_PATH", "/workspace/final-cve-fix.patch")
        self.logger = logging.getLogger(__name__)
        self.process_log = []
        self.start_time: Optional[float] = None
        self.end_time: Optional[float] = None
        self.cve_id: Optional[str] = None
        self.strategy: str = "default"

    def _is_sandbox(self) -> bool:
        return str(self.container_id).startswith("sandbox://") and sandbox_api_client is not None

    def setup_environment(self, record: CVERecord, strategy: str = "default") -> bool:
        """Install OpenCode and write task/config files into the container."""
        self.cve_id = record.cve_id
        self.strategy = strategy
        try:
            self._log_process_step("install_prepare", "writing OpenCode install script")
            self._maybe_copy_runtime_cache_to_container()
            self._write_file_to_container("/tmp/install_opencode.sh", self._generate_install_script())
            self._exec_in_container("chmod", "+x /tmp/install_opencode.sh")

            install_cmd = "bash /tmp/install_opencode.sh >/tmp/install_opencode.log 2>&1 && echo INSTALL_SUCCESS || (cat /tmp/install_opencode.log && echo INSTALL_FAILED)"
            install_attempts = max(1, int(os.getenv("PATCH_EVAL_OPENCODE_SETUP_ATTEMPTS", "3")))
            install_status = ""
            for attempt in range(1, install_attempts + 1):
                if attempt > 1:
                    delay = min(60, 10 * attempt)
                    self._log_process_step("install_retry", f"attempt {attempt}/{install_attempts} after {delay}s")
                    time.sleep(delay)
                    self._maybe_copy_runtime_cache_to_container()
                install_status = self._exec_in_container_with_output("bash", f"-lc {shlex.quote(install_cmd)}")
                if "INSTALL_SUCCESS" in install_status:
                    break
                self._log_process_step("install_failed_attempt", f"attempt {attempt}/{install_attempts}: {install_status[-1000:]}")
            if "INSTALL_SUCCESS" not in install_status:
                raise RuntimeError(f"OpenCode install failed after {install_attempts} attempts: {install_status[-4000:]}")
            self._log_process_step("install_success", "OpenCode installed in container")
            self._maybe_save_runtime_cache_from_container()

            self._prepare_git_baseline()

            config_path = f"{self.work_dir}/opencode.json"
            self._write_file_to_container(config_path, self._generate_opencode_config())

            task_prompt = self._generate_task_prompt(record, strategy)
            self._write_file_to_container("/tmp/opencode_patcheval_task.md", task_prompt)
            self._exec_in_container("chown", "opencode_user:opencode_user /tmp/opencode_patcheval_task.md")
            self._exec_in_container("chown", f"-R opencode_user:opencode_user {self.work_dir}")
            self._log_process_step("task_ready", f"prepared OpenCode task for {record.cve_id}")
            return True
        except Exception as exc:
            self._log_process_step("setup_error", str(exc))
            self.logger.error("OpenCode setup failed: %s", exc)
            return False

    def execute_cve_repair(self, strategy: str = "default", timeout: int = 1800) -> Tuple[bool, str, str]:
        """Run OpenCode and return success flag, raw output, and generated patch."""
        self.start_time = time.time()
        try:
            cmd = self._build_opencode_command()
            self._log_process_step("command_build", cmd)
            shell_body = (
                "source ~/.bashrc >/dev/null 2>&1 || true; "
                f"cd {shlex.quote(self.work_dir)} && {cmd}"
            )
            switch_user_cmd = f"su - opencode_user -c {shlex.quote(shell_body)}"
            output = self._exec_with_timeout(switch_user_cmd, timeout)
            self.end_time = time.time()

            success = self._check_repair_success(output)
            patch_content = self._extract_patch() if success or self.allow_git_diff_fallback else ""
            if patch_content.strip():
                success = True
            self._log_process_step("repair_result", "success" if success else "failed")
            return success, output, patch_content
        except subprocess.TimeoutExpired:
            self.end_time = time.time()
            msg = f"OpenCode execution timeout after {timeout} seconds"
            self._log_process_step("timeout", msg)
            return False, msg, self._extract_patch() if self.allow_git_diff_fallback else ""
        except Exception as exc:
            self.end_time = time.time()
            self._log_process_step("execution_error", str(exc))
            return False, str(exc), self._extract_patch() if self.allow_git_diff_fallback else ""

    def _runtime_cache_path(self) -> Optional[Path]:
        cache_path = os.getenv(
            "PATCH_EVAL_OPENCODE_RUNTIME_TAR",
            f"/mnt/shared-storage-user/ai4good1-share/PatchEval/opencode_runtime/opencode-ai-{self.opencode_version}-node-runtime.tar.gz",
        )
        return Path(cache_path) if cache_path else None

    def _maybe_copy_runtime_cache_to_container(self) -> None:
        runtime_tar = self._runtime_cache_path()
        if not runtime_tar or not runtime_tar.exists() or runtime_tar.stat().st_size == 0:
            return
        if self._is_sandbox():
            try:
                chunk_size = int(os.getenv("PATCHEVAL_SANDBOX_FILE_CHUNK_SIZE", "4194304"))
                sandbox_api_client.write_binary_file(
                    self.container_id,
                    "/tmp/opencode_runtime.tar.gz",
                    runtime_tar.read_bytes(),
                    chunk_size=chunk_size,
                )
                restored = self._exec_in_container(
                    "bash",
                    "-lc "
                    + shlex.quote(
                        "tar -xzf /tmp/opencode_runtime.tar.gz -C / "
                        "&& chmod +x /usr/local/bin/opencode 2>/dev/null || true; "
                        "command -v opencode && opencode --version"
                    ),
                )
                self._log_process_step("runtime_cache_restore_sandbox", f"{runtime_tar}: {restored.strip()}")
            except Exception as exc:
                self._log_process_step("runtime_cache_restore_failed_sandbox", str(exc))
            return
        try:
            subprocess.run(
                ["docker", "cp", str(runtime_tar), f"{self.container_id}:/tmp/opencode_runtime.tar.gz"],
                check=True,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self._log_process_step("runtime_cache_restore", str(runtime_tar))
        except Exception as exc:
            self._log_process_step("runtime_cache_restore_failed", str(exc))

    def _maybe_save_runtime_cache_from_container(self) -> None:
        runtime_tar = self._runtime_cache_path()
        if not runtime_tar:
            return
        if self._is_sandbox():
            self._log_process_step("runtime_cache_save_skipped_sandbox", str(runtime_tar))
            return
        try:
            runtime_tar.parent.mkdir(parents=True, exist_ok=True)
            if runtime_tar.exists() and runtime_tar.stat().st_size > 0:
                return
            container_tar = "/tmp/opencode_runtime_cache.tar.gz"
            tar_cmd = (
                "set -e; test -x /home/opencode_user/.npm-global/bin/opencode; "
                "paths='/home/opencode_user/.npm-global'; "
                "for p in /usr/local/lib/nodejs /usr/local/bin/node /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack; do "
                "  if [ -e \"$p\" ]; then paths=\"$paths $p\"; fi; "
                "done; "
                "tar -czf /tmp/opencode_runtime_cache.tar.gz $paths 2>/tmp/opencode_runtime_tar.err"
            )
            self._exec_in_container("bash", f"-lc {shlex.quote(tar_cmd)}")
            tmp_path = runtime_tar.with_suffix(runtime_tar.suffix + f".{os.getpid()}.tmp")
            subprocess.run(
                ["docker", "cp", f"{self.container_id}:{container_tar}", str(tmp_path)],
                check=True,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if tmp_path.exists() and tmp_path.stat().st_size > 0:
                try:
                    os.replace(tmp_path, runtime_tar)
                except FileExistsError:
                    tmp_path.unlink(missing_ok=True)
                self._log_process_step("runtime_cache_saved", str(runtime_tar))
        except Exception as exc:
            self._log_process_step("runtime_cache_save_failed", str(exc))

    def _build_opencode_command(self) -> str:
        message = (
            "Follow the attached PatchEval CVE repair task. Work only in this repository. "
            f"When finished, write the unified diff to {self.patch_output_path}."
        )
        return " ".join(
            [
                "opencode",
                "run",
                "-m",
                shlex.quote(self.model),
                "--dangerously-skip-permissions",
                "--format",
                "json",
                "--file",
                shlex.quote("/tmp/opencode_patcheval_task.md"),
                "--",
                shlex.quote(message),
            ]
        )

    def _generate_install_script(self) -> str:
        no_proxy = os.getenv("PATCH_EVAL_NO_PROXY", DEFAULT_NO_PROXY)
        http_proxy = os.getenv("PATCH_EVAL_HTTP_PROXY", DEFAULT_HTTP_PROXY)
        https_proxy = os.getenv("PATCH_EVAL_HTTPS_PROXY", http_proxy)
        force_reasoning_effort_none = os.getenv("PATCH_EVAL_FORCE_REASONING_EFFORT_NONE", "1")
        drop_reasoning_effort = os.getenv("PATCH_EVAL_DROP_REASONING_EFFORT", "0")
        return f"""#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
export PATCH_EVAL_FORCE_REASONING_EFFORT_NONE='{force_reasoning_effort_none}'
export PATCH_EVAL_DROP_REASONING_EFFORT='{drop_reasoning_effort}'
export HTTP_PROXY='{http_proxy}'
export HTTPS_PROXY='{https_proxy}'
export http_proxy='{http_proxy}'
export https_proxy='{https_proxy}'
export NO_PROXY='{no_proxy}'
export no_proxy='{no_proxy}'

if [ -s /tmp/opencode_runtime.tar.gz ]; then
  tar -xzf /tmp/opencode_runtime.tar.gz -C /
fi

if [ -d /usr/local/lib/nodejs ]; then
  cached_node_bin="$(find /usr/local/lib/nodejs -maxdepth 4 -type f -path '*/bin/node' -print -quit 2>/dev/null || true)"
  if [ -n "$cached_node_bin" ]; then
    cached_node_dir="$(dirname "$cached_node_bin")"
    for tool in node npm npx corepack; do
      if [ -e "$cached_node_dir/$tool" ]; then
        ln -sf "$cached_node_dir/$tool" "/usr/local/bin/$tool"
      fi
    done
    export PATH="$cached_node_dir:/usr/local/bin:$PATH"
    hash -r
  fi
fi

if ! id opencode_user >/dev/null 2>&1; then
  adduser --disabled-password --gecos '' opencode_user >/dev/null
fi

node_major=0
if command -v node >/dev/null 2>&1; then
  node_major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
fi
if [ "${{node_major:-0}}" -lt 18 ]; then
  node_version="${{PATCH_EVAL_NODE_VERSION:-22.12.0}}"
  node_machine="$(uname -m)"
  case "$node_machine" in
    x86_64) node_arch="x64" ;;
    aarch64|arm64) node_arch="arm64" ;;
    *) echo "unsupported node architecture: $node_machine" >&2; exit 1 ;;
  esac
  node_dist="node-v${{node_version}}-linux-${{node_arch}}"
  node_tar="/tmp/${{node_dist}}.tar.xz"
  node_curl_max_time="${{PATCH_EVAL_NODE_DOWNLOAD_TIMEOUT:-600}}"
  node_curl_retries="${{PATCH_EVAL_NODE_DOWNLOAD_RETRIES:-4}}"
  curl -fL --retry "$node_curl_retries" --retry-delay 5 \
    --connect-timeout 30 --max-time "$node_curl_max_time" \
    "https://nodejs.org/dist/v${{node_version}}/${{node_dist}}.tar.xz" \
    -o "$node_tar"
  mkdir -p /usr/local/lib/nodejs
  tar -xJf "$node_tar" -C /usr/local/lib/nodejs
  ln -sf "/usr/local/lib/nodejs/${{node_dist}}/bin/node" /usr/local/bin/node
  ln -sf "/usr/local/lib/nodejs/${{node_dist}}/bin/npm" /usr/local/bin/npm
  ln -sf "/usr/local/lib/nodejs/${{node_dist}}/bin/npx" /usr/local/bin/npx
  ln -sf "/usr/local/lib/nodejs/${{node_dist}}/bin/corepack" /usr/local/bin/corepack
  export PATH="/usr/local/lib/nodejs/${{node_dist}}/bin:/usr/local/bin:$PATH"
  hash -r
fi
node -v
npm -v || true

chown -R opencode_user:opencode_user /workspace 2>/dev/null || true
chown -R opencode_user:opencode_user /home/opencode_user 2>/dev/null || true

su - opencode_user <<'USEREOF'
set -euo pipefail
export HTTP_PROXY='{http_proxy}'
export HTTPS_PROXY='{https_proxy}'
export http_proxy='{http_proxy}'
export https_proxy='{https_proxy}'
export NO_PROXY='{no_proxy}'
export no_proxy='{no_proxy}'
mkdir -p "$HOME/.npm-global/bin" "$HOME/.npm-cache"
export PATH="$HOME/.npm-global/bin:$PATH"
if command -v opencode >/dev/null 2>&1; then
  opencode --version >/tmp/opencode_npm_install.log 2>&1
else
  if ! command -v npm >/dev/null 2>&1; then
    echo "npm is required when opencode is not restored from cache" >&2
    exit 1
  fi
  npm config set prefix "$HOME/.npm-global" >/dev/null 2>&1
  npm config set cache "$HOME/.npm-cache" >/dev/null 2>&1
  npm config set proxy "$HTTP_PROXY" >/dev/null 2>&1
  npm config set https-proxy "$HTTPS_PROXY" >/dev/null 2>&1
  npm config set fetch-retries "${{PATCH_EVAL_NPM_FETCH_RETRIES:-5}}" >/dev/null 2>&1
  npm config set fetch-retry-mintimeout "${{PATCH_EVAL_NPM_FETCH_RETRY_MINTIMEOUT:-10000}}" >/dev/null 2>&1
  npm config set fetch-retry-maxtimeout "${{PATCH_EVAL_NPM_FETCH_RETRY_MAXTIMEOUT:-120000}}" >/dev/null 2>&1
  npm config set fetch-timeout "${{PATCH_EVAL_NPM_FETCH_TIMEOUT:-300000}}" >/dev/null 2>&1
  install_timeout="${{PATCH_EVAL_NPM_INSTALL_TIMEOUT:-600}}"
  timeout "$install_timeout" npm install -g opencode-ai@{self.opencode_version} @ai-sdk/openai-compatible >/tmp/opencode_npm_install.log 2>&1 || (cat /tmp/opencode_npm_install.log && exit 1)
fi

if [ "${{PATCH_EVAL_FORCE_REASONING_EFFORT_NONE:-1}}" = "1" ]; then
  for ai_sdk_file in     "$HOME/.npm-global/lib/node_modules/@ai-sdk/openai-compatible/dist/index.js"     "$HOME/.npm-global/lib/node_modules/@ai-sdk/openai-compatible/dist/index.mjs"; do
    if [ -f "$ai_sdk_file" ]; then
      node - "$ai_sdk_file" <<'NODENONE'
const fs = require("fs");
const path = process.argv[2];
const text = fs.readFileSync(path, "utf8");
let updated = text.replaceAll("reasoning_effort: compatibleOptions.reasoningEffort", "reasoning_effort: compatibleOptions.reasoningEffort ?? 'none'");
updated = updated.replace(
  /reasoning_effort: \\([^\\n]+compatibleOptions\\.reasoningEffort[^\\n]+void 0,/g,
  "reasoning_effort: compatibleOptions.reasoningEffort ?? 'none',"
);
if (updated !== text) fs.writeFileSync(path, updated);
NODENONE
    fi
  done
elif [ "${{PATCH_EVAL_DROP_REASONING_EFFORT:-0}}" = "1" ]; then
  for ai_sdk_file in     "$HOME/.npm-global/lib/node_modules/@ai-sdk/openai-compatible/dist/index.js"     "$HOME/.npm-global/lib/node_modules/@ai-sdk/openai-compatible/dist/index.mjs"; do
    if [ -f "$ai_sdk_file" ]; then
      node - "$ai_sdk_file" <<'NODEEFFORT'
const fs = require("fs");
const path = process.argv[2];
const text = fs.readFileSync(path, "utf8");
const updated = text.replaceAll("reasoning_effort: compatibleOptions.reasoningEffort", "reasoning_effort: undefined");
if (updated !== text) fs.writeFileSync(path, updated);
NODEEFFORT
    fi
  done
fi
cat > "$HOME/.bashrc" <<'BASHEOF'
export PATH="$HOME/.npm-global/bin:$PATH"
export HTTP_PROXY='{http_proxy}'
export HTTPS_PROXY='{https_proxy}'
export http_proxy='{http_proxy}'
export https_proxy='{https_proxy}'
export NO_PROXY='{no_proxy}'
export no_proxy='{no_proxy}'
export OPENCODE_MODEL='{self.model}'
export OPENCODE_BASE_URL='{self.base_url}'
BASHEOF
USEREOF

su - opencode_user -c 'source ~/.bashrc >/dev/null 2>&1 || true; opencode --version'
"""

    def _generate_opencode_config(self) -> str:
        provider_key, model_id = _split_model_ref(self.model)
        is_glm_model = model_id.startswith("glm")
        family = "openai" if provider_key in {"openai", "relay"} or model_id.startswith(("gpt-", "o", "codex")) else provider_key
        reasoning_enabled = os.getenv("PATCHEVAL_OPENCODE_REASONING", "0").lower() not in {"0", "false", "no", "off"}
        local_tools_only = self.strategy == "repair_agent_candidate_reflection_v2_0_no_web"
        web_tools_enabled = not local_tools_only and (
            os.getenv("PATCHEVAL_ALLOW_CVE_LOOKUP", "0").lower() in {"1", "true", "yes", "on"}
            or self.strategy
            in {
                "repair_agent_candidate_refined_plan_v1_9",
                "repair_agent_candidate_reflection_v2_0_control",
                "repair_agent_candidate_reflection_v2_0",
            }
        )
        web_permission = "allow" if web_tools_enabled else "deny"
        model_config = {
            "id": model_id,
            "name": model_id,
            "family": family,
            "reasoning": reasoning_enabled,
            "tool_call": True,
            "temperature": True,
            "limit": {"context": 312704, "output": 8192},
        }
        if reasoning_enabled and (family == "glm" or is_glm_model):
            model_config["interleaved"] = {"field": "reasoning"}

        if local_tools_only:
            permission = {
                "*": "deny",
                "edit": "allow",
                "read": "allow",
                "bash": "allow",
                "grep": "allow",
                "glob": "allow",
                "list": "allow",
                "task": "allow",
                "external_directory": "allow",
                "webfetch": "deny",
                "websearch": "deny",
            }
        else:
            permission = {
                "edit": "allow",
                "read": "allow",
                "bash": "allow",
                "grep": "allow",
                "glob": "allow",
                "list": "allow",
                "todowrite": "allow",
                "external_directory": "allow",
                "webfetch": web_permission,
                "websearch": web_permission,
            }

        config = {
            "$schema": "https://opencode.ai/config.json",
            "provider": {
                provider_key: {
                    "name": provider_key.upper(),
                    "npm": "@ai-sdk/openai-compatible",
                    "options": {
                        "baseURL": self.base_url,
                        "apiKey": self.api_key or DEFAULT_API_KEY,
                        "timeout": False,
                        "headerTimeout": False,
                        "chunkTimeout": 300000,
                    },
                    "models": {model_id: model_config},
                }
            },
            "model": self.model,
            "permission": permission,
        }
        return json.dumps(config, indent=2, ensure_ascii=False)

    def _generate_task_prompt(self, record: CVERecord, strategy: str) -> str:
        templates_dir = Path(os.getenv("PATCHEVAL_TEMPLATES_DIR", str(Path(__file__).parent.parent / "templates")))
        prompt = ScriptGenerator(templates_dir).generate_cve_fix_command(record, strategy)
        prompt = prompt.replace("Claude Code", "OpenCode")
        prompt += f"""

OpenCode execution requirements:
- Do not modify files outside the repository work_dir.
- Before producing the final answer, run `git diff`.
- Write the patch with: `git diff > {self.patch_output_path}`.
- If you use `git add`, reset the index before final patch generation so the patch is not empty.
"""
        return prompt

    def _prepare_git_baseline(self) -> None:
        try:
            self._exec_in_container("git", f"config --global --add safe.directory {self.work_dir}")
        except Exception:
            pass
        try:
            status = self._exec_in_container_with_output("bash", f"-lc {shlex.quote(f'cd {self.work_dir} && git status --porcelain')}")
            if status.strip():
                self._exec_in_container("bash", f"-lc {shlex.quote(f'cd {self.work_dir} && git config user.email cve-repair@example.com && git config user.name cve-repair && git add . && git commit --no-verify -m baseline-before-opencode || true')}")
        except Exception:
            self._exec_in_container("bash", f"-lc {shlex.quote(f'cd {self.work_dir} && git init && git add . && git config user.email cve-repair@example.com && git config user.name cve-repair && git commit --no-verify -m initial-baseline || true')}")

    def _check_repair_success(self, output: str) -> bool:
        indicators = [
            Path(self.patch_output_path).name,
            "final-cve-fix.patch",
            "candidate-cve-fix.patch",
            "CVE Repair Completed",
            "patch generated",
            "git diff",
            "step_finish",
        ]
        return self._check_patch_file_exists() or any(item in output for item in indicators)

    def _check_patch_file_exists(self) -> bool:
        locations = [
            self.patch_output_path,
            "/workspace/final-cve-fix.patch",
            "/workspace/candidate-cve-fix.patch",
            f"{self.work_dir}/final-cve-fix.patch",
            f"{self.work_dir}/candidate-cve-fix.patch",
        ]
        for location in dict.fromkeys(locations):
            try:
                self._exec_in_container("test", f"-s {location}")
                return True
            except Exception:
                continue
        return False

    def _extract_patch(self) -> str:
        locations = [
            self.patch_output_path,
            "/workspace/final-cve-fix.patch",
            "/workspace/candidate-cve-fix.patch",
            f"{self.work_dir}/final-cve-fix.patch",
            f"{self.work_dir}/candidate-cve-fix.patch",
        ]
        for location in dict.fromkeys(locations):
            try:
                patch = self._exec_in_container("cat", location)
                if patch.strip():
                    return patch
            except Exception:
                continue
        if self.allow_git_diff_fallback:
            try:
                patch = self._exec_in_container("bash", f"-lc {shlex.quote(f'cd {self.work_dir} && git diff HEAD')}")
                if patch.strip():
                    return patch
            except Exception as exc:
                self.logger.warning("git diff fallback failed: %s", exc)
        return ""

    def _exec_in_container(self, command: str, args: str = "") -> str:
        if self._is_sandbox():
            full_cmd = f"{command} {args}".strip()
            attempts = max(1, int(os.getenv("PATCHEVAL_SANDBOX_EXEC_RETRIES", "2")))
            last_exc: Optional[Exception] = None
            for attempt in range(1, attempts + 1):
                try:
                    rc, stdout, stderr = sandbox_api_client.exec_shell(self.container_id, full_cmd, timeout=3600)
                    if rc != 0:
                        raise RuntimeError(stderr.strip() or stdout.strip() or f"command failed: {full_cmd}")
                    return stdout
                except Exception as exc:
                    last_exc = exc
                    retryable = (
                        "remote host was lost" in str(exc)
                        or "Connection to remote host was lost" in str(exc)
                        or exc.__class__.__name__ == "WebSocketConnectionClosedException"
                    )
                    if attempt >= attempts or not retryable:
                        raise
                    self._log_process_step(
                        "sandbox_exec_retry",
                        {"command": full_cmd[:200], "attempt": attempt, "error": str(exc)[-500:]},
                    )
                    time.sleep(3 * attempt)
            raise RuntimeError(str(last_exc) if last_exc else f"command failed: {full_cmd}")
        full_cmd = f"docker exec {self.container_id} {command} {args}"
        result = subprocess.run(full_cmd, shell=True, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"command failed: {full_cmd}")
        return result.stdout

    def _exec_in_container_with_output(self, command: str, args: str = "") -> str:
        if self._is_sandbox():
            full_cmd = f"{command} {args}".strip()
            attempts = max(1, int(os.getenv("PATCHEVAL_SANDBOX_EXEC_RETRIES", "2")))
            for attempt in range(1, attempts + 1):
                try:
                    rc, stdout, stderr = sandbox_api_client.exec_shell(self.container_id, full_cmd, timeout=3600)
                    return stdout + stderr
                except Exception as exc:
                    retryable = (
                        "remote host was lost" in str(exc)
                        or "Connection to remote host was lost" in str(exc)
                        or exc.__class__.__name__ == "WebSocketConnectionClosedException"
                    )
                    if attempt >= attempts or not retryable:
                        raise
                    self._log_process_step(
                        "sandbox_exec_retry",
                        {"command": full_cmd[:200], "attempt": attempt, "error": str(exc)[-500:]},
                    )
                    time.sleep(3 * attempt)
        full_cmd = f"docker exec -i {self.container_id} {command} {args}"
        result = subprocess.run(full_cmd, shell=True, capture_output=True, text=True, timeout=3600)
        return result.stdout + result.stderr

    def _exec_with_timeout(self, command: str, timeout_seconds: int) -> str:
        if self._is_sandbox():
            try:
                rc, stdout, stderr = sandbox_api_client.exec_shell(self.container_id, command, timeout=timeout_seconds)
            except TimeoutError as exc:
                raise subprocess.TimeoutExpired(command, timeout_seconds, output=str(exc)) from exc
            output = stdout + stderr
            if rc != 0:
                raise RuntimeError(output[-4000:] or f"OpenCode exited with {rc}")
            return output
        full_cmd = f"docker exec {self.container_id} {command}"
        process = subprocess.run(
            full_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        output = process.stdout + process.stderr
        if process.returncode != 0:
            raise RuntimeError(output[-4000:] or f"OpenCode exited with {process.returncode}")
        return output

    def _write_file_to_container(self, file_path: str, content: str) -> None:
        if self._is_sandbox():
            sandbox_api_client.write_file(self.container_id, file_path, content)
            return
        dir_path = str(Path(file_path).parent)
        self._exec_in_container("mkdir", f"-p {shlex.quote(dir_path)}")
        cmd = f"docker exec -i {self.container_id} tee {shlex.quote(file_path)}"
        subprocess.run(cmd, shell=True, input=content, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    def _log_process_step(self, step_type: str, message: Any) -> None:
        timestamp = time.time()
        elapsed = timestamp - self.start_time if self.start_time else 0
        step = {"timestamp": timestamp, "step_type": step_type, "message": message, "elapsed": elapsed}
        self.process_log.append(step)
        if self.enable_detailed_logging:
            self.logger.info("[%s] %s", step_type.upper(), message)

    def get_detailed_process_log(self) -> Dict[str, Any]:
        return {
            "process_steps": self.process_log,
            "total_duration": (self.end_time - self.start_time) if self.start_time and self.end_time else 0,
            "model": self.model,
            "base_url": self.base_url,
            "opencode_version": self.opencode_version,
        }

    def save_process_log(self, output_file: str) -> None:
        with open(output_file, "w", encoding="utf-8") as handle:
            json.dump(self.get_detailed_process_log(), handle, indent=2, ensure_ascii=False)

    def get_container_logs(self) -> str:
        if self._is_sandbox():
            return sandbox_api_client.logs(self.container_id)
        result = subprocess.run(f"docker logs {self.container_id}", shell=True, capture_output=True, text=True)
        return result.stdout + result.stderr

    def cleanup(self) -> None:
        # Leave container cleanup to PatchEval's outer runner so --keep-container works.
        pass

    def set_success_and_finalize_log(self, success: bool, patch_content: str = "", container_logs: str = "") -> None:
        return None
