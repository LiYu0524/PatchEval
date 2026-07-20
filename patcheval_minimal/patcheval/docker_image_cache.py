
# Copyright (c) 2025 ByteDance Ltd. and/or its affiliates
# Licensed under the Apache License, Version 2.0.
"""Shared Docker image cache helpers for PatchEval.

The primary cache is /mnt/shared-storage-user/ai4good1-share/PatchEval/images.
It contains registry-style image directories produced from GHCR blobs. The helper
can also read/write legacy docker-save tar files in the same directory.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

import docker

DEFAULT_DOCKER_IMAGE_CACHE_DIR = Path("/mnt/shared-storage-user/ai4good1-share/PatchEval/images")
DEFAULT_DOCKER_CACHE_ROOT = DEFAULT_DOCKER_IMAGE_CACHE_DIR.parent
DOCKER_IMAGE_CACHE_ENV = "PATCHEVAL_DOCKER_IMAGE_CACHE_DIR"
DOCKER_CACHE_ROOT_ENV = "PATCHEVAL_DOCKER_CACHE_ROOT"
DOCKER_CACHE_TMP_ENV = "PATCHEVAL_DOCKER_CACHE_TMP_DIR"

# Serialize local Docker image deletion when samples finish concurrently.
_LOCAL_IMAGE_REMOVE_LOCK = threading.Lock()


def get_docker_cache_root() -> Path:
    return Path(os.getenv(DOCKER_CACHE_ROOT_ENV, str(DEFAULT_DOCKER_CACHE_ROOT))).expanduser()


def get_docker_image_cache_dir() -> Path:
    default_dir = DEFAULT_DOCKER_IMAGE_CACHE_DIR
    if DOCKER_CACHE_ROOT_ENV in os.environ and DOCKER_IMAGE_CACHE_ENV not in os.environ:
        default_dir = get_docker_cache_root() / "images"
    return Path(os.getenv(DOCKER_IMAGE_CACHE_ENV, str(default_dir))).expanduser()


def get_docker_cache_tmp_dir() -> Path:
    default_dir = get_docker_image_cache_dir().parent / "tmp"
    return Path(os.getenv(DOCKER_CACHE_TMP_ENV, str(default_dir))).expanduser()


def _readable_image_name(image_name: str, keep_registry: bool = True) -> str:
    name = image_name
    if not keep_registry and "/" in name:
        first, rest = name.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            name = rest
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")


def image_to_cache_path(image_name: str) -> Path:
    readable = _readable_image_name(image_name, keep_registry=True)
    digest = hashlib.sha256(image_name.encode("utf-8")).hexdigest()[:12]
    return get_docker_image_cache_dir() / f"{readable}.{digest}.tar"


def image_to_cache_dir(image_name: str) -> Path:
    return get_docker_image_cache_dir() / _readable_image_name(image_name, keep_registry=False)


def image_cache_path(image_name: str) -> Optional[Path]:
    tar_path = image_to_cache_path(image_name)
    if tar_path.exists() and tar_path.stat().st_size > 0:
        return tar_path
    dir_path = image_to_cache_dir(image_name)
    if (dir_path / "manifest.json").exists():
        return dir_path
    return None


def image_cache_exists(image_name: str) -> bool:
    return image_cache_path(image_name) is not None


def image_exists(client: docker.DockerClient, image_name: str) -> bool:
    try:
        client.images.get(image_name)
        return True
    except docker.errors.ImageNotFound:
        return False
    except docker.errors.NotFound:
        return False


def _run_docker_load(tar_path: Path, image_name: str, client: docker.DockerClient, logger: logging.Logger) -> None:
    result = subprocess.run(["docker", "load", "-i", str(tar_path)], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"docker load failed for {tar_path}: {result.stderr or result.stdout}")
    if not image_exists(client, image_name):
        raise RuntimeError(f"docker load completed but image is still unavailable: {image_name}")


def _load_registry_blob_dir(cache_dir: Path, image_name: str, client: docker.DockerClient, logger: logging.Logger) -> None:
    manifest_path = cache_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(manifest_path)

    tmp_root = get_docker_cache_tmp_dir()
    tmp_root.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="patcheval-docker-archive-", dir=tmp_root))
    tar_path = work_dir.with_suffix(".tar")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        config_digest = manifest["config"]["digest"].split(":", 1)[1]
        config_name = f"{config_digest}.json"
        shutil.copy2(cache_dir / config_digest, work_dir / config_name)

        layer_entries: list[str] = []
        for index, layer in enumerate(manifest.get("layers", [])):
            digest = layer["digest"].split(":", 1)[1]
            src = cache_dir / digest
            if not src.exists():
                raise FileNotFoundError(src)
            layer_id = hashlib.sha256(f"{index}:{digest}".encode("utf-8")).hexdigest()
            layer_dir = work_dir / layer_id
            layer_dir.mkdir(parents=True)
            layer_tar = layer_dir / "layer.tar"
            with gzip.open(src, "rb") as reader, layer_tar.open("wb") as writer:
                shutil.copyfileobj(reader, writer, length=1024 * 1024)
            (layer_dir / "VERSION").write_text("1.0\n", encoding="utf-8")
            (layer_dir / "json").write_text(json.dumps({"id": layer_id}), encoding="utf-8")
            layer_entries.append(f"{layer_id}/layer.tar")

        docker_manifest = [{"Config": config_name, "RepoTags": [image_name], "Layers": layer_entries}]
        (work_dir / "manifest.json").write_text(json.dumps(docker_manifest), encoding="utf-8")

        with tarfile.open(tar_path, "w") as tar:
            for path in [work_dir / "manifest.json", work_dir / config_name]:
                tar.add(path, arcname=path.name)
            for layer_entry in layer_entries:
                layer_dir_name = layer_entry.split("/", 1)[0]
                for name in ["VERSION", "json", "layer.tar"]:
                    path = work_dir / layer_dir_name / name
                    tar.add(path, arcname=f"{layer_dir_name}/{name}")

        logger.info("Loading Docker image from registry-blob cache: %s -> %s", image_name, cache_dir)
        _run_docker_load(tar_path, image_name, client, logger)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        try:
            tar_path.unlink()
        except FileNotFoundError:
            pass


def load_image_from_cache(image_name: str, client: Optional[docker.DockerClient] = None, logger: Optional[logging.Logger] = None) -> bool:
    client = client or docker.from_env()
    log = logger or logging.getLogger(__name__)

    cache_path = image_to_cache_path(image_name)
    if cache_path.exists() and cache_path.stat().st_size > 0:
        log.info("Loading Docker image from shared tar cache: %s -> %s", image_name, cache_path)
        _run_docker_load(cache_path, image_name, client, log)
        return True

    cache_dir = image_to_cache_dir(image_name)
    if (cache_dir / "manifest.json").exists():
        _load_registry_blob_dir(cache_dir, image_name, client, log)
        return True

    return False


def save_image_to_cache(image_name: str, logger: Optional[logging.Logger] = None) -> Path:
    cache_path = image_to_cache_path(image_name)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    log = logger or logging.getLogger(__name__)
    log.info("Saving Docker image to shared tar cache: %s -> %s", image_name, cache_path)
    result = subprocess.run(["docker", "save", "-o", str(tmp_path), image_name], capture_output=True, text=True)
    if result.returncode != 0:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise RuntimeError(f"docker save failed for {image_name}: {result.stderr or result.stdout}")
    tmp_path.replace(cache_path)
    return cache_path


def remove_local_image(image_name: str, client: Optional[docker.DockerClient] = None, logger: Optional[logging.Logger] = None) -> bool:
    """Remove only the local Docker daemon image for one finished sample.

    Shared cache files under /mnt/shared-storage-user/.../PatchEval/images and
    evaluation logs are intentionally untouched. The lock makes concurrent
    workers perform Docker image cleanup one by one.
    """
    client = client or docker.from_env()
    log = logger or logging.getLogger(__name__)
    with _LOCAL_IMAGE_REMOVE_LOCK:
        try:
            client.images.remove(image=image_name, force=False, noprune=False)
            log.info("Removed local Docker image after use: %s", image_name)
            return True
        except docker.errors.ImageNotFound:
            return False
        except docker.errors.APIError as exc:
            log.warning("Failed to remove local Docker image %s: %s", image_name, exc)
            return False


def ensure_image_available(
    image_name: str,
    client: Optional[docker.DockerClient] = None,
    logger: Optional[logging.Logger] = None,
    puller: Optional[Callable[[str], None]] = None,
) -> str:
    """Ensure image is locally usable, preferring the shared cache.

    Returns one of: local, cache, pulled, pulled-cache-save-failed.
    """
    client = client or docker.from_env()
    log = logger or logging.getLogger(__name__)

    if image_exists(client, image_name):
        log.info("Docker image already available locally: %s", image_name)
        return "local"

    if load_image_from_cache(image_name, client=client, logger=log):
        return "cache"

    log.info("Docker image not in shared cache; pulling from registry: %s", image_name)
    if puller is not None:
        puller(image_name)
    else:
        client.images.pull(image_name)

    if not image_exists(client, image_name):
        raise RuntimeError(f"Pulled image is still unavailable: {image_name}")

    try:
        save_image_to_cache(image_name, logger=log)
        return "pulled"
    except Exception as exc:
        log.warning("Pulled %s but failed to save it to shared cache %s: %s", image_name, get_docker_image_cache_dir(), exc)
        return "pulled-cache-save-failed"
