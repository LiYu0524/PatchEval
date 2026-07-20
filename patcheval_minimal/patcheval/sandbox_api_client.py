"""Small OpenSandbox/Sandbox API client used by PatchEval runners.

Enabled only when PATCHEVAL_RUNTIME is set to sandbox, sandbox_api, or brainbox.
The Docker runner remains the default path.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import urlencode

import requests
import websocket

LOGGER = logging.getLogger(__name__)
_SANDBOX_TOKENS: Dict[str, str] = {}
_ENV_MEMORY_CACHE: Dict[str, str] = {}


def enabled() -> bool:
    return os.getenv("PATCHEVAL_RUNTIME", "").lower() in {"sandbox", "sandbox_api", "brainbox"}


def _base_url() -> str:
    return os.getenv("SANDBOX_API_BASE", "https://h.pjlab.org.cn/brainbox/v1").rstrip("/")


def _project() -> str:
    return os.getenv("SANDBOX_PROJECT", "ailab-ai4good1")


def _api_key() -> str:
    key = os.getenv("SANDBOX_API_KEY") or os.getenv("OPEN_SANDBOX_API_KEY")
    if not key:
        ak = os.getenv("SANDBOX_AK") or os.getenv("OPEN_SANDBOX_AK")
        sk = os.getenv("SANDBOX_SK") or os.getenv("OPEN_SANDBOX_SK")
        if ak and sk:
            key = f"{ak}:{sk}"
    if not key:
        raise RuntimeError("Sandbox API key is not configured")
    return key


def _headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = {
        "OPEN-SANDBOX-API-KEY": _api_key(),
        "Content-Type": "application/json",
    }
    if extra:
        headers.update(extra)
    return headers


def _params(params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    merged = {"project": _project()}
    if params:
        merged.update(params)
    return merged


def _request(method: str, path: str, *, params: Optional[Dict[str, Any]] = None,
             json_body: Optional[Dict[str, Any]] = None, timeout: int = 60) -> Any:
    url = f"{_base_url()}{path}"
    response = requests.request(
        method,
        url,
        params=_params(params),
        json=json_body,
        headers=_headers(),
        timeout=timeout,
    )
    if response.status_code >= 400:
        body = response.text[:1000]
        raise RuntimeError(f"Sandbox API {method} {path} failed: {response.status_code} {body}")
    if not response.text.strip():
        return {}
    return response.json()


def _state_of(info: Dict[str, Any]) -> str:
    status = info.get("status")
    if isinstance(status, dict):
        return str(status.get("state") or status.get("reason") or "")
    if status:
        return str(status)
    return str(info.get("runState") or "")


def _items_of(response: Any) -> Iterable[Dict[str, Any]]:
    if isinstance(response, dict):
        items = response.get("items") or response.get("data") or []
        if isinstance(items, list):
            return items
    if isinstance(response, list):
        return response
    return []


def _env_profile(image_uri: str) -> Dict[str, str]:
    resources_cpu = os.getenv("PATCHEVAL_SANDBOX_CPU", "4")
    resources_memory = os.getenv("PATCHEVAL_SANDBOX_MEMORY", "4Gi")
    return {
        "image": image_uri,
        "cpu": resources_cpu,
        "memory": resources_memory,
        "request_cpu": os.getenv("PATCHEVAL_SANDBOX_REQUEST_CPU", resources_cpu),
        "request_memory": os.getenv("PATCHEVAL_SANDBOX_REQUEST_MEMORY", resources_memory),
        "prewarm": os.getenv("PATCHEVAL_SANDBOX_PREWARM_SIZE", "0"),
        "capacity": os.getenv("PATCHEVAL_SANDBOX_INSTANCE_CAPACITY", "200"),
        "lifecycle": os.getenv("PATCHEVAL_SANDBOX_LIFECYCLE_MINUTES", "180"),
    }


def _safe_name(image_uri: str) -> str:
    tail = image_uri.rsplit("/", 1)[-1].split(":", 1)[0]
    tail = re.sub(r"[^a-z0-9-]+", "-", tail.lower()).strip("-") or "image"
    profile = _env_profile(image_uri)
    digest = hashlib.sha1(json.dumps(profile, sort_keys=True).encode("utf-8")).hexdigest()[:10]
    return f"patcheval-{tail}-{digest}"[:120]


def _env_cache_key(image_uri: str) -> str:
    return _safe_name(image_uri)


def map_image_uri(image_name: str) -> str:
    mapping_file = os.getenv("PATCHEVAL_SANDBOX_IMAGE_MAP_FILE")
    if mapping_file and Path(mapping_file).exists():
        path = Path(mapping_file)
        for raw in path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            row = json.loads(raw)
            source = row.get("source") or row.get("image") or row.get("from")
            target = row.get("target") or row.get("sandbox_image") or row.get("to")
            if source == image_name and target:
                return target
    if image_name.startswith("ghcr.io/anonymous2578-data/"):
        tail = image_name.rsplit("/", 1)[-1]
        return f"registry-v2.h.pjlab.org.cn/ailab-ai4good1/{tail}"
    return image_name


def _cache_path() -> Path:
    return Path(os.getenv(
        "PATCHEVAL_SANDBOX_ENV_CACHE",
        str(Path.home() / ".cache" / "patcheval" / "sandbox_env_cache.json"),
    ))


def _load_cache() -> Dict[str, str]:
    path = _cache_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {str(k): str(v) for k, v in data.items() if v}
    except Exception:
        return {}


def _save_cache(cache: Dict[str, str]) -> None:
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _with_cache_lock(fn):
    lock_path = _cache_path().with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock_file:
        try:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        except Exception:
            pass
        try:
            return fn()
        finally:
            try:
                import fcntl
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass


def _find_environment_by_name(name: str) -> Optional[Dict[str, Any]]:
    try:
        response = _request(
            "GET",
            "/sandbox-environments",
            params={"keyword": name, "page": 1, "pageSize": 100},
            timeout=60,
        )
        for item in _items_of(response):
            if item.get("name") == name:
                return item
    except Exception as exc:
        LOGGER.warning("Sandbox environment lookup failed for %s: %s", name, exc)
    return None


def ensure_environment(image_name: str) -> str:
    if not enabled():
        raise RuntimeError("Sandbox runtime is not enabled")
    image_uri = map_image_uri(image_name)
    cache_key = _env_cache_key(image_uri)
    if cache_key in _ENV_MEMORY_CACHE:
        return _ENV_MEMORY_CACHE[cache_key]

    def locked() -> str:
        cache = _load_cache()
        cached = cache.get(cache_key)
        if cached:
            _ENV_MEMORY_CACHE[cache_key] = cached
            return cached

        name = _safe_name(image_uri)
        found = _find_environment_by_name(name)
        if found and found.get("id"):
            env_id = str(found["id"])
            cache[cache_key] = env_id
            _save_cache(cache)
            _ENV_MEMORY_CACHE[cache_key] = env_id
            LOGGER.info("Using existing sandbox environment %s for %s", env_id, image_uri)
            return env_id

        resources = {
            "cpu": os.getenv("PATCHEVAL_SANDBOX_CPU", "4"),
            "memory": os.getenv("PATCHEVAL_SANDBOX_MEMORY", "4Gi"),
        }
        requests_spec = {
            "cpu": os.getenv("PATCHEVAL_SANDBOX_REQUEST_CPU", resources["cpu"]),
            "memory": os.getenv("PATCHEVAL_SANDBOX_REQUEST_MEMORY", resources["memory"]),
        }
        body = {
            "name": name,
            "description": f"PatchEval environment for {image_uri}"[:256],
            "image": {"uri": image_uri},
            "entrypoint": ["/bin/sh", "-lc", "sleep infinity"],
            "resources": resources,
            "resourceRequests": requests_spec,
            "prewarmSize": int(os.getenv("PATCHEVAL_SANDBOX_PREWARM_SIZE", "0")),
            "instanceCapacity": int(os.getenv("PATCHEVAL_SANDBOX_INSTANCE_CAPACITY", "200")),
            "defaultLifecycleMinutes": int(os.getenv("PATCHEVAL_SANDBOX_LIFECYCLE_MINUTES", "180")),
            "requestTimeoutSeconds": int(os.getenv("PATCHEVAL_SANDBOX_REQUEST_TIMEOUT", "7200")),
        }
        try:
            created = _request("POST", "/sandbox-environments", json_body=body, timeout=120)
        except Exception as exc:
            if "409" not in str(exc):
                raise
            found = _find_environment_by_name(name)
            if not found or not found.get("id"):
                raise
            created = found
        env_id = str(created.get("id") or created.get("environmentId") or "")
        if not env_id:
            raise RuntimeError(f"Sandbox environment creation returned no id for {image_uri}")
        cache[cache_key] = env_id
        _save_cache(cache)
        _ENV_MEMORY_CACHE[cache_key] = env_id
        LOGGER.info("Sandbox environment ready %s for %s", env_id, image_uri)
        return env_id

    return _with_cache_lock(locked)


def sandbox_id(container_id: str) -> str:
    if not str(container_id).startswith("sandbox://"):
        raise ValueError(f"not a sandbox container id: {container_id}")
    return str(container_id).split("sandbox://", 1)[1]


def create_sandbox(image_name: str, problem_id: str, modelname: str = "") -> str:
    image_uri = map_image_uri(image_name)
    env_id = ensure_environment(image_name)
    name_bits = re.sub(r"[^a-z0-9-]+", "-", f"patcheval-{problem_id}-{modelname}".lower()).strip("-")
    name = f"{name_bits}-{int(time.time())}"[:120]
    resources = {
        "cpu": os.getenv("PATCHEVAL_SANDBOX_CPU", "4"),
        "memory": os.getenv("PATCHEVAL_SANDBOX_MEMORY", "4Gi"),
    }
    requests_spec = {
        "cpu": os.getenv("PATCHEVAL_SANDBOX_REQUEST_CPU", resources["cpu"]),
        "memory": os.getenv("PATCHEVAL_SANDBOX_REQUEST_MEMORY", resources["memory"]),
    }
    body = {
        "name": name,
        "environmentId": env_id,
        "type": "custom",
        "entrypoint": ["/bin/sh", "-lc", "sleep infinity"],
        "resources": resources,
        "resourceRequests": requests_spec,
        "lifecycleMinutes": int(os.getenv("PATCHEVAL_SANDBOX_LIFECYCLE_MINUTES", "180")),
        "requestTimeoutSeconds": int(os.getenv("PATCHEVAL_SANDBOX_REQUEST_TIMEOUT", "7200")),
        "metadata": {
            "problem_id": problem_id,
            "model": modelname or "",
            "image": image_uri,
        },
    }
    retries = max(1, int(os.getenv("PATCHEVAL_SANDBOX_CREATE_RETRIES", "6")))
    response: Dict[str, Any] = {}
    last_error: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            response = _request("POST", "/sandboxes", json_body=body, timeout=120)
            break
        except Exception as exc:
            last_error = exc
            if "capacity_exceeded" not in str(exc) or attempt >= retries:
                raise
            delay = min(60, 10 * attempt)
            LOGGER.warning("Sandbox capacity exceeded for %s/%s; retrying in %ss (%s/%s)", problem_id, env_id, delay, attempt, retries)
            time.sleep(delay)
    if not response and last_error is not None:
        raise last_error
    sid = str(response.get("id") or response.get("sandboxId") or "")
    if not sid:
        raise RuntimeError(f"Sandbox creation returned no id for {problem_id}")
    token = str(response.get("accessToken") or response.get("endpoints", {}).get("accessToken") or "")
    if not token:
        raise RuntimeError(f"Sandbox creation returned no access token for {problem_id}: {sid}")
    _SANDBOX_TOKENS[sid] = token
    LOGGER.info("Created sandbox %s for %s model=%s env=%s", sid, problem_id, modelname or "", env_id)
    wait_for_running(sid)
    return f"sandbox://{sid}"


def get_sandbox(sid: str) -> Dict[str, Any]:
    return _request("GET", f"/sandboxes/{sid}", timeout=60)


def wait_for_running(sid: str) -> Dict[str, Any]:
    deadline = time.time() + int(os.getenv("PATCHEVAL_SANDBOX_START_TIMEOUT", "900"))
    last: Dict[str, Any] = {}
    while time.time() < deadline:
        last = get_sandbox(sid)
        state = _state_of(last).lower()
        if state in {"running", "ready", "started"} or str(last.get("runState", "")).lower() == "running":
            return last
        if state in {"failed", "error", "terminated", "stopped"}:
            raise RuntimeError(f"Sandbox {sid} entered state {state}: {last}")
        time.sleep(5)
    raise RuntimeError(f"Sandbox {sid} did not become running; last state: {_state_of(last)}")


def _ws_url(sid: str) -> str:
    base = _base_url()
    if base.startswith("https://"):
        base = "wss://" + base[len("https://"):]
    elif base.startswith("http://"):
        base = "ws://" + base[len("http://"):]
    query = urlencode(
        {
            "project": _project(),
            "command": ["/bin/sh", "-s"],
            "stdin": "true",
            "stdout": "true",
            "stderr": "true",
            "tty": "false",
        },
        doseq=True,
    )
    return f"{base}/sandboxes/{sid}/exec?{query}"


def exec_shell(container_id: str, command: str, timeout: int = 3600, stream_log_path: Optional[str] = None) -> Tuple[int, str, str]:
    sid = sandbox_id(container_id)
    token = _SANDBOX_TOKENS.get(sid)
    if not token:
        raise RuntimeError(f"Missing access token for sandbox {sid}")
    marker = f"__PATCHEVAL_RC_{int(time.time() * 1000)}_{os.getpid()}__"
    configured_heartbeat = max(1, int(os.getenv("PATCHEVAL_SANDBOX_EXEC_HEARTBEAT", "5")))
    heartbeat_seconds = max(1, min(configured_heartbeat, max(1, int(timeout) // 3)))
    heartbeat = f"__PATCHEVAL_HEARTBEAT_{int(time.time() * 1000)}_{os.getpid()}__"
    if stream_log_path:
        script = f"""
__patcheval_cmd=$(mktemp /tmp/patcheval-exec-cmd.XXXXXX)
cat >"$__patcheval_cmd" <<'PATCHEVAL_EXEC_COMMAND'
{command}
PATCHEVAL_EXEC_COMMAND
(
  while true; do
    sleep {heartbeat_seconds}
    printf '\n{heartbeat} %s\n' "$(date +%s)"
  done
) &
__patcheval_hb_pid=$!
bash "$__patcheval_cmd"
rc=$?
kill "$__patcheval_hb_pid" 2>/dev/null || true
wait "$__patcheval_hb_pid" 2>/dev/null || true
printf '\n{marker}%s\n' "$rc"
exit $rc
"""
    else:
        script = f"""
__patcheval_out=$(mktemp /tmp/patcheval-exec-out.XXXXXX)
__patcheval_err=$(mktemp /tmp/patcheval-exec-err.XXXXXX)
__patcheval_rc=$(mktemp /tmp/patcheval-exec-rc.XXXXXX)
__patcheval_cmd=$(mktemp /tmp/patcheval-exec-cmd.XXXXXX)
cat >"$__patcheval_cmd" <<'PATCHEVAL_EXEC_COMMAND'
{command}
PATCHEVAL_EXEC_COMMAND
(
bash "$__patcheval_cmd"
printf '%s' "$?" >"$__patcheval_rc"
) >"$__patcheval_out" 2>"$__patcheval_err" &
__patcheval_pid=$!
while [ ! -s "$__patcheval_rc" ]; do
  sleep {heartbeat_seconds}
  if [ ! -s "$__patcheval_rc" ]; then
    printf '\n{heartbeat} %s\n' "$(date +%s)"
  fi
done
wait "$__patcheval_pid" 2>/dev/null || true
rc=$(cat "$__patcheval_rc")
cat "$__patcheval_out"
cat "$__patcheval_err" >&2
printf '\n{marker}%s\n' "$rc"
exit $rc
"""
    ws = websocket.create_connection(
        _ws_url(sid),
        header=[
            f"OPEN-SANDBOX-API-KEY: {_api_key()}",
            f"X-Sandbox-Access-Token: {token}",
        ],
        subprotocols=["v4.channel.k8s.io"],
        timeout=timeout,
    )
    stdout_parts = []
    stderr_parts = []
    rc: Optional[int] = None
    stream_handle = None
    if stream_log_path:
        stream_path = Path(stream_log_path)
        stream_path.parent.mkdir(parents=True, exist_ok=True)
        stream_handle = stream_path.open("a", encoding="utf-8")
    try:
        ws.send_binary(b"\x00" + script.encode("utf-8"))
        ws.settimeout(1)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                frame = ws.recv()
            except websocket.WebSocketTimeoutException:
                if rc is not None:
                    break
                continue
            except websocket.WebSocketConnectionClosedException:
                if rc is not None:
                    break
                raise
            if frame is None:
                break
            if isinstance(frame, str):
                data = frame.encode("utf-8", "replace")
            else:
                data = frame
            if not data:
                continue
            channel = data[0]
            text = data[1:].decode("utf-8", "replace")
            if stream_handle is not None and channel in {1, 2}:
                stream_handle.write(text)
                stream_handle.flush()
            if channel == 1:
                stdout_parts.append(text)
            elif channel == 2:
                stderr_parts.append(text)
            elif channel == 3:
                stderr_parts.append(text)
                match = re.search(r"exit code (\d+)", text)
                if match:
                    rc = int(match.group(1))
            combined = "".join(stdout_parts)
            idx = combined.rfind(marker)
            if idx != -1:
                after = combined[idx + len(marker):].strip().splitlines()[0]
                try:
                    rc = int(after)
                except Exception:
                    rc = 1
                stdout_parts = [combined[:idx].rstrip("\n")]
                break
        if rc is None:
            raise TimeoutError(f"Sandbox exec timed out after {timeout}s")
        return rc, "".join(stdout_parts), "".join(stderr_parts)
    finally:
        if stream_handle is not None:
            try:
                stream_handle.close()
            except Exception:
                pass
        try:
            ws.close()
        except Exception:
            pass


def exec_checked(container_id: str, command: str, timeout: int = 3600) -> str:
    rc, stdout, stderr = exec_shell(container_id, command, timeout=timeout)
    if rc != 0:
        raise RuntimeError(f"sandbox command failed rc={rc}: {stderr[-2000:] or stdout[-2000:]}")
    return stdout


def write_file(container_id: str, file_path: str, content: str) -> None:
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    parent = str(Path(file_path).parent)
    script = f"mkdir -p {parent}\nbase64 -d > {file_path} <<'PATCHEVAL_FILE'\n{encoded}\nPATCHEVAL_FILE\n"
    exec_checked(container_id, script, timeout=600)


def logs(container_id: str) -> str:
    sid = sandbox_id(container_id)
    try:
        response = _request("GET", f"/sandboxes/{sid}/diagnostics/logs", timeout=60)
        if isinstance(response, str):
            return response
        return json.dumps(response, ensure_ascii=False, indent=2)
    except Exception as exc:
        return f"sandbox diagnostics logs unavailable: {exc}"


def stop(container_id: str) -> None:
    if os.getenv("PATCHEVAL_SANDBOX_STOP_AFTER", "1") in {"0", "false", "False", "no"}:
        return
    sid = sandbox_id(container_id)
    try:
        _request("POST", f"/sandboxes/{sid}/stop", timeout=60)
    except Exception as exc:
        LOGGER.warning("Failed to stop sandbox %s: %s", sid, exc)

# OpenCode/C2 overrides: support explicit registry fallback when some images live
# under registry-v2.h.pjlab.org.cn and others under registry.h.pjlab.org.cn.
def _candidate_image_uris(image_name: str) -> list[str]:
    candidates: list[str] = []

    def add(value: str | None) -> None:
        if not value:
            return
        value = str(value).strip()
        if value and value not in candidates:
            candidates.append(value)

    mapping_file = os.getenv("PATCHEVAL_SANDBOX_IMAGE_MAP_FILE")
    if mapping_file and Path(mapping_file).exists():
        path = Path(mapping_file)
        for raw in path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            row = json.loads(raw)
            source = row.get("source") or row.get("image") or row.get("from")
            target = row.get("target") or row.get("sandbox_image") or row.get("to")
            if source == image_name and target:
                add(str(target))

    if image_name.startswith("ghcr.io/anonymous2578-data/"):
        tail = image_name.rsplit("/", 1)[-1]
        prefixes = os.getenv(
            "PATCHEVAL_SANDBOX_IMAGE_PREFIXES",
            "registry-v2.h.pjlab.org.cn/ailab-ai4good1,registry.h.pjlab.org.cn/ailab-ai4good1",
        )
        for prefix in prefixes.split(","):
            prefix = prefix.strip().rstrip("/")
            if prefix:
                add(f"{prefix}/{tail}")

    if image_name.startswith(("registry-v2.h.pjlab.org.cn/", "registry.h.pjlab.org.cn/")):
        tail = image_name.rsplit("/", 1)[-1]
        prefixes = os.getenv(
            "PATCHEVAL_SANDBOX_IMAGE_PREFIXES",
            "registry-v2.h.pjlab.org.cn/ailab-ai4good1,registry.h.pjlab.org.cn/ailab-ai4good1",
        )
        for prefix in prefixes.split(","):
            prefix = prefix.strip().rstrip("/")
            if prefix:
                add(f"{prefix}/{tail}")

    add(image_name)
    return candidates


def map_image_uri(image_name: str) -> str:  # type: ignore[override]
    return _candidate_image_uris(image_name)[0]


def _ensure_environment_for_image_uri(image_uri: str) -> str:
    cache_key = _env_cache_key(image_uri)
    if cache_key in _ENV_MEMORY_CACHE:
        return _ENV_MEMORY_CACHE[cache_key]

    def locked() -> str:
        cache = _load_cache()
        cached = cache.get(cache_key)
        if cached:
            _ENV_MEMORY_CACHE[cache_key] = cached
            return cached

        name = _safe_name(image_uri)
        found = _find_environment_by_name(name)
        if found and found.get("id"):
            env_id = str(found["id"])
            cache[image_uri] = env_id
            _save_cache(cache)
            _ENV_MEMORY_CACHE[image_uri] = env_id
            LOGGER.info("Using existing sandbox environment %s for %s", env_id, image_uri)
            return env_id

        resources = {
            "cpu": os.getenv("PATCHEVAL_SANDBOX_CPU", "4"),
            "memory": os.getenv("PATCHEVAL_SANDBOX_MEMORY", "4Gi"),
        }
        requests_spec = {
            "cpu": os.getenv("PATCHEVAL_SANDBOX_REQUEST_CPU", resources["cpu"]),
            "memory": os.getenv("PATCHEVAL_SANDBOX_REQUEST_MEMORY", resources["memory"]),
        }
        body = {
            "name": name,
            "description": f"PatchEval environment for {image_uri}"[:256],
            "image": {"uri": image_uri},
            "entrypoint": ["/bin/sh", "-lc", "sleep infinity"],
            "resources": resources,
            "resourceRequests": requests_spec,
            "prewarmSize": int(os.getenv("PATCHEVAL_SANDBOX_PREWARM_SIZE", "0")),
            "instanceCapacity": int(os.getenv("PATCHEVAL_SANDBOX_INSTANCE_CAPACITY", "200")),
            "defaultLifecycleMinutes": int(os.getenv("PATCHEVAL_SANDBOX_LIFECYCLE_MINUTES", "180")),
            "requestTimeoutSeconds": int(os.getenv("PATCHEVAL_SANDBOX_REQUEST_TIMEOUT", "7200")),
        }
        try:
            created = _request("POST", "/sandbox-environments", json_body=body, timeout=120)
        except Exception as exc:
            if "409" not in str(exc):
                raise
            found = _find_environment_by_name(name)
            if not found or not found.get("id"):
                raise
            created = found
        env_id = str(created.get("id") or created.get("environmentId") or "")
        if not env_id:
            raise RuntimeError(f"Sandbox environment creation returned no id for {image_uri}")
        cache[image_uri] = env_id
        _save_cache(cache)
        _ENV_MEMORY_CACHE[image_uri] = env_id
        LOGGER.info("Sandbox environment ready %s for %s", env_id, image_uri)
        return env_id

    return _with_cache_lock(locked)


def ensure_environment(image_name: str) -> str:  # type: ignore[override]
    if not enabled():
        raise RuntimeError("Sandbox runtime is not enabled")
    errors: list[str] = []
    for image_uri in _candidate_image_uris(image_name):
        try:
            return _ensure_environment_for_image_uri(image_uri)
        except Exception as exc:
            errors.append(f"{image_uri}: {exc}")
            LOGGER.warning("Sandbox environment candidate failed for %s: %s", image_uri, exc)
    raise RuntimeError("Sandbox environment creation failed for all image candidates: " + " | ".join(errors))


def write_binary_file(container_id: str, file_path: str, content: bytes, chunk_size: int = 1024 * 1024) -> None:
    parent = str(Path(file_path).parent)
    exec_checked(container_id, f"mkdir -p {parent}\n: > {file_path}\n", timeout=600)
    for offset in range(0, len(content), chunk_size):
        encoded = base64.b64encode(content[offset:offset + chunk_size]).decode("ascii")
        script = f"base64 -d >> {file_path} <<'PATCHEVAL_FILE_CHUNK'\n{encoded}\nPATCHEVAL_FILE_CHUNK\n"
        exec_checked(container_id, script, timeout=600)

