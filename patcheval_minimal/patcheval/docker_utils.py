# Copyright (c) 2025 ByteDance Ltd. and/or its affiliates
# Licensed under the Apache License, Version 2.0.
"""Docker helpers for the OpenCode PatchEval adapter."""

import logging
import os
import re
import time
from typing import Any

try:
    import docker
except ImportError:  # pragma: no cover - depends on the host runtime
    docker = None  # type: ignore[assignment]

try:
    from . import sandbox_api_client
except Exception:  # pragma: no cover - optional runtime adapter
    sandbox_api_client = None  # type: ignore[assignment]

MAX_RETRIES = 3
RETRY_DELAY_BASE = 2
_SANDBOX_BY_NAME: dict[str, str] = {}


def _require_docker() -> Any:
    if docker is None:
        raise RuntimeError("Python docker SDK is required when PATCHEVAL_RUNTIME is not sandbox_api")
    return docker


def _sandbox_enabled() -> bool:
    return sandbox_api_client is not None and sandbox_api_client.enabled()


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "opencode"


def run_work_container_no_mount(image_name: str, problem_id: str, semaphore: Any, modelname: str) -> str:
    container_name = f"bench.{problem_id}.{_safe_name(modelname)}.work"
    stop_container(container_name)
    if _sandbox_enabled():
        with semaphore:
            logging.info("Starting sandbox work container: %s", container_name)
            container_id = sandbox_api_client.create_sandbox(image_name, problem_id, modelname)
            _SANDBOX_BY_NAME[container_name] = container_id
            return container_id
    docker_mod = _require_docker()
    client = docker_mod.from_env()
    env = {
        "HTTP_PROXY": os.getenv(
            "PATCH_EVAL_HTTP_PROXY",
            "http://httpproxy-headless.kubebrain.svc.pjlab.local:3128",
        ),
        "NO_PROXY": os.getenv(
            "PATCH_EVAL_NO_PROXY",
            "localhost,127.0.0.1,s-20260617120135-5zqn6.ailab-pj.pjh-service.org.cn,10.102.254.106,.pjh-service.org.cn,.pjlab.org.cn,10.0.0.0/8,100.96.0.0/12",
        ),
    }
    env["HTTPS_PROXY"] = os.getenv("PATCH_EVAL_HTTPS_PROXY", env["HTTP_PROXY"])
    env["http_proxy"] = env["HTTP_PROXY"]
    env["https_proxy"] = env["HTTPS_PROXY"]
    env["no_proxy"] = env["NO_PROXY"]
    with semaphore:
        logging.info("Starting work container: %s", container_name)
        container = client.containers.run(
            name=container_name,
            image=image_name,
            command="sleep 7200",
            detach=True,
            remove=False,
            environment=env,
            mem_limit="4g",
            cpu_quota=400000,
            extra_hosts={"host.docker.internal": "172.17.0.1"},
        )
        time.sleep(2)
        container.reload()
        if container.status != "running":
            raise RuntimeError(f"Container {container_name} failed to start")
        return container.id


def pull_image_with_retry(image_name: str, semaphore: Any, max_retries: int = MAX_RETRIES) -> str:
    if _sandbox_enabled():
        for attempt in range(max_retries + 1):
            try:
                with semaphore:
                    logging.info("Ensuring sandbox environment for image %s (attempt %s/%s)", image_name, attempt + 1, max_retries + 1)
                    sandbox_api_client.ensure_environment(image_name)
                    return sandbox_api_client.map_image_uri(image_name)
            except Exception as exc:
                if attempt == max_retries:
                    raise RuntimeError(f"Failed to prepare sandbox image {image_name}: {exc}") from exc
                time.sleep(RETRY_DELAY_BASE ** (attempt + 1))
    docker_mod = _require_docker()
    from .docker_image_cache import ensure_image_available, get_docker_image_cache_dir

    client = docker_mod.from_env()
    for attempt in range(max_retries + 1):
        try:
            with semaphore:
                logging.info(
                    "Ensuring image %s via shared Docker cache %s (attempt %s/%s)",
                    image_name,
                    get_docker_image_cache_dir(),
                    attempt + 1,
                    max_retries + 1,
                )
                source = ensure_image_available(image_name, client=client, logger=logging.getLogger(__name__))
                logging.info("Image %s ready from %s", image_name, source)
                return source
        except Exception as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Failed to prepare image {image_name}: {exc}") from exc
            time.sleep(RETRY_DELAY_BASE ** (attempt + 1))


def stop_container(container_name: str, force: bool = False) -> None:
    if _sandbox_enabled():
        container_id = _SANDBOX_BY_NAME.pop(container_name, "")
        if container_id:
            sandbox_api_client.stop(container_id)
            logging.info("Stopped sandbox: %s (%s)", container_name, container_id)
        else:
            logging.debug("Sandbox %s not found in this process", container_name)
        return
    docker_mod = _require_docker()
    try:
        client = docker_mod.from_env()
        container = client.containers.get(container_name)
        container.remove(force=True)
        logging.info("Removed container: %s", container_name)
    except docker_mod.errors.NotFound:
        logging.debug("Container %s not found", container_name)
    except Exception as exc:
        logging.warning("Failed to stop container %s: %s", container_name, exc)
