#!/usr/bin/env python3
"""PatchEval-compatible synchronous adapter over the OpenSandbox SDK."""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from brainbox_client import (
    BrainboxClient,
    BrainboxHTTPError,
    build_environment_spec,
    sdk_domain_from_api_base,
)


def _truthy(value: Optional[str], default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() not in {"", "0", "false", "no", "off"}


def _load_image_map(path: Path) -> Dict[str, str]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    rows = json.loads(text) if stripped.startswith("[") else [json.loads(line) for line in text.splitlines() if line.strip()]
    if not isinstance(rows, list):
        raise ValueError(f"Image map must contain a list or JSONL records: {path}")
    mapping: Dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"Image map record must be an object: {row!r}")
        source = row.get("source") or row.get("image") or row.get("from")
        target = row.get("target") or row.get("sandbox_image") or row.get("to")
        if source and target:
            mapping[str(source)] = str(target)
    return mapping


def map_image(image_name: str, environ: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if environ is None else environ
    map_file = str(env.get("PATCHEVAL_SANDBOX_IMAGE_MAP_FILE") or "").strip()
    if map_file:
        mapped = _load_image_map(Path(map_file).expanduser()).get(image_name)
        if mapped:
            return mapped
    if image_name.startswith(("registry.h.pjlab.org.cn/", "registry-v2.h.pjlab.org.cn/")):
        return image_name
    match = re.fullmatch(r"ghcr\.io/anonymous2578-data/([^/]+:[^/]+)", image_name)
    if match:
        project = str(env.get("SANDBOX_PROJECT") or "ailab-ai4good1").strip()
        prefix = str(env.get("PATCHEVAL_SANDBOX_IMAGE_PREFIX") or f"registry-v2.h.pjlab.org.cn/{project}").rstrip("/")
        return f"{prefix}/{match.group(1)}"
    return image_name


def _load_sdk() -> Tuple[Any, Any, Any]:
    try:
        from opensandbox.config.connection_sync import ConnectionConfigSync
        from opensandbox.models.execd import RunCommandOpts
        from opensandbox.sync.sandbox import SandboxSync
    except ImportError as exc:
        raise RuntimeError(
            "opensandbox==0.1.9 is required; install the skill requirements before creating a sandbox"
        ) from exc
    return SandboxSync, ConnectionConfigSync, RunCommandOpts


def _run_command_opts(timeout: Optional[int]) -> Any:
    _, _, run_command_opts = _load_sdk()
    return run_command_opts(timeout=timedelta(seconds=timeout)) if timeout else run_command_opts()


def _join_messages(messages: Any) -> str:
    return "".join(str(getattr(message, "text", "") or "") for message in (messages or []))


class Sandbox:
    """Compatibility class consumed by the bundled PatchEval scripts."""

    def __init__(self, sandbox_id: str, image: str, sdk: Any, manager: BrainboxClient, connection_config: Any) -> None:
        self.id = sandbox_id
        self.image = image
        self._sdk = sdk
        self._manager = manager
        self._connection_config = connection_config
        self._closed = False

    @classmethod
    def create(cls, image_name: str, name: str = "sandbox") -> "Sandbox":
        mapped_image = map_image(image_name)
        manager = BrainboxClient(timeout=float(os.getenv("SANDBOX_REQUEST_TIMEOUT", "60")))
        cpu = os.getenv("PATCHEVAL_SANDBOX_CPU", "4")
        memory = os.getenv("PATCHEVAL_SANDBOX_MEMORY", "4Gi")
        request_cpu = os.getenv("PATCHEVAL_SANDBOX_REQUEST_CPU")
        request_memory = os.getenv("PATCHEVAL_SANDBOX_REQUEST_MEMORY")
        lifecycle = int(os.getenv("PATCHEVAL_SANDBOX_LIFECYCLE_MINUTES", "180"))
        environment_id = ""
        auto_environment = _truthy(os.getenv("PATCHEVAL_SANDBOX_AUTO_ENV"), True)
        if auto_environment:
            spec = build_environment_spec(
                mapped_image,
                cpu=cpu,
                memory=memory,
                request_cpu=request_cpu,
                request_memory=request_memory,
                lifecycle_minutes=lifecycle,
                instance_capacity=int(os.getenv("PATCHEVAL_SANDBOX_INSTANCE_CAPACITY", "100")),
                prewarm_size=int(os.getenv("PATCHEVAL_SANDBOX_PREWARM_SIZE", "0")),
                name_prefix=os.getenv("PATCHEVAL_SANDBOX_ENV_PREFIX", "patcheval"),
            )
            environment = manager.ensure_environment(spec).info
            environment_id = str(environment.get("id") or "")
            if not environment_id:
                raise RuntimeError("Brainbox environment response contains no id")

        sandbox_sync, config_sync, _ = _load_sdk()
        api_domain = sdk_domain_from_api_base(manager.api_base)
        config = config_sync(
            domain=api_domain,
            api_key=manager.credential,
            protocol=api_domain.split(":", 1)[0],
            use_server_proxy=True,
            request_timeout=timedelta(seconds=float(os.getenv("SANDBOX_REQUEST_TIMEOUT", "60"))),
        )
        ready_seconds = int(os.getenv("PATCHEVAL_SANDBOX_READY_TIMEOUT", "300"))
        skip_health = _truthy(os.getenv("PATCHEVAL_SANDBOX_SKIP_HEALTH_CHECK"), False)
        if environment_id:
            try:
                created = manager.create_sandbox(
                    {"environmentId": environment_id, "name": name, "lifecycleMinutes": lifecycle}
                )
            except BrainboxHTTPError:
                raise
            except Exception as exc:
                raise RuntimeError(
                    f"Sandbox creation request for {name!r} returned no result; outcome is unknown. "
                    "Inspect active sandboxes before retrying."
                ) from exc
            sandbox_id = str(created.get("id") or "")
            if not sandbox_id:
                raise RuntimeError(
                    f"Brainbox returned no sandbox id for {name!r}; creation outcome is unknown. "
                    "Inspect active sandboxes before retrying."
                )
            try:
                manager.wait_sandbox(sandbox_id, timeout=ready_seconds)
                sdk = sandbox_sync.connect(
                    sandbox_id,
                    connection_config=config,
                    connect_timeout=timedelta(seconds=ready_seconds),
                    skip_health_check=skip_health,
                )
            except Exception as creation_error:
                try:
                    manager.stop_sandbox(sandbox_id)
                except Exception as cleanup_error:
                    raise RuntimeError(
                        f"Sandbox {sandbox_id} initialization failed and stop also failed: "
                        f"{type(cleanup_error).__name__}: {cleanup_error}"
                    ) from creation_error
                raise
        else:
            sdk = sandbox_sync.create(
                mapped_image,
                connection_config=config,
                timeout=timedelta(minutes=lifecycle),
                ready_timeout=timedelta(seconds=ready_seconds),
                resource={"cpu": cpu, "memory": memory},
                metadata={"name": name, "source": "pjlab-sandbox-skill"},
                entrypoint=["sleep", "inf"],
                skip_health_check=skip_health,
            )
        return cls(sdk.id, mapped_image, sdk, manager, config)

    @classmethod
    def connect(cls, sandbox_id: str) -> "Sandbox":
        manager = BrainboxClient(timeout=float(os.getenv("SANDBOX_REQUEST_TIMEOUT", "60")))
        info = manager.get_sandbox(sandbox_id)
        image = str((info.get("image") or {}).get("uri") or "")
        sandbox_sync, config_sync, _ = _load_sdk()
        api_domain = sdk_domain_from_api_base(manager.api_base)
        config = config_sync(
            domain=api_domain,
            api_key=manager.credential,
            protocol=api_domain.split(":", 1)[0],
            use_server_proxy=True,
            request_timeout=timedelta(seconds=float(os.getenv("SANDBOX_REQUEST_TIMEOUT", "60"))),
        )
        sdk = sandbox_sync.connect(
            sandbox_id,
            connection_config=config,
            connect_timeout=timedelta(seconds=int(os.getenv("PATCHEVAL_SANDBOX_READY_TIMEOUT", "300"))),
        )
        return cls(sandbox_id, image, sdk, manager, config)

    def exec(self, command: str, timeout: Optional[int] = None) -> Tuple[int, str, str]:
        execution = self._sdk.commands.run(command, opts=_run_command_opts(timeout))
        stdout = _join_messages(getattr(getattr(execution, "logs", None), "stdout", []))
        stdout += _join_messages(getattr(execution, "result", []))
        stderr = _join_messages(getattr(getattr(execution, "logs", None), "stderr", []))
        error = getattr(execution, "error", None)
        if error:
            message = f"{getattr(error, 'name', 'ExecutionError')}: {getattr(error, 'value', '')}".rstrip()
            stderr += ("\n" if stderr and not stderr.endswith("\n") else "") + message + "\n"
        exit_code = getattr(execution, "exit_code", None)
        rc = int(exit_code) if exit_code is not None else (1 if error else 0)
        return rc, stdout, stderr

    def write_text(self, path: str, text: str) -> None:
        self._sdk.files.write_file(path, text, mode=644)

    def renew(self, minutes: int) -> Any:
        if minutes < 1:
            raise ValueError("minutes must be positive")
        response = self._sdk.renew(timedelta(minutes=minutes))
        self.reconnect()
        return response

    def reconnect(self) -> "Sandbox":
        sandbox_sync, _, _ = _load_sdk()
        self._sdk.close()
        sdk = sandbox_sync.connect(
            self.id,
            connection_config=self._connection_config,
            connect_timeout=timedelta(seconds=int(os.getenv("PATCHEVAL_SANDBOX_READY_TIMEOUT", "300"))),
        )
        self._sdk = sdk
        self._closed = False
        return self

    def close(self) -> None:
        if not self._closed:
            self._sdk.close()
            self._closed = True

    def stop(self) -> None:
        cleanup_error: Optional[Exception] = None
        try:
            if _truthy(os.getenv("PATCHEVAL_SANDBOX_STOP_AFTER"), True):
                self._manager.stop_sandbox(self.id)
        except Exception as exc:
            cleanup_error = exc
            print(f"warning: failed to stop sandbox {self.id}: {type(exc).__name__}: {exc}", file=sys.stderr)
        finally:
            self.close()
        if cleanup_error and _truthy(os.getenv("PATCHEVAL_SANDBOX_STRICT_CLEANUP"), False):
            raise cleanup_error

    def delete(self) -> None:
        try:
            self._manager.delete_sandbox(self.id)
        finally:
            self.close()
