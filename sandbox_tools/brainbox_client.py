#!/usr/bin/env python3
"""Small Brainbox management API client with project scoping and redaction."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen


DEFAULT_API_BASE = "https://h.pjlab.org.cn/brainbox/v1"
DEFAULT_PROJECT = "ailab-ai4good1"
Transport = Callable[[str, str, Mapping[str, str], Optional[bytes], float], Tuple[int, bytes]]


class BrainboxError(RuntimeError):
    """Raised for a failed Brainbox management operation."""


class BrainboxHTTPError(BrainboxError):
    """Raised for a non-successful Brainbox HTTP response."""

    def __init__(self, status: int, method: str, path: str, detail: str) -> None:
        self.status = status
        self.method = method
        self.path = path
        super().__init__(f"Brainbox {method} {path} returned HTTP {status}: {detail}")


@dataclass(frozen=True)
class EnsureEnvironmentResult:
    info: Dict[str, Any]
    created: bool


def _first(mapping: Mapping[str, str], names: Iterable[str]) -> str:
    for name in names:
        value = str(mapping.get(name) or "").strip()
        if value:
            return value
    return ""


def resolve_credential(environ: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if environ is None else environ
    combined = _first(env, ("OPEN_SANDBOX_API_KEY", "SANDBOX_API_KEY"))
    if combined:
        return combined
    ak = _first(env, ("OPEN_SANDBOX_AK", "SANDBOX_AK"))
    sk = _first(env, ("OPEN_SANDBOX_SK", "SANDBOX_SK"))
    if ak and sk:
        return f"{ak}:{sk}"
    raise RuntimeError("Sandbox API credential is required in OPEN_SANDBOX_API_KEY or AK/SK variables")


def normalize_api_base(value: Optional[str]) -> str:
    base = (value or DEFAULT_API_BASE).strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError("Sandbox API base must use http:// or https://")
    if not base.endswith("/v1"):
        base += "/v1"
    return base


def sdk_domain_from_api_base(value: str) -> str:
    base = normalize_api_base(value)
    return base[:-3].rstrip("/")


def _default_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    data: Optional[bytes],
    timeout: float,
) -> Tuple[int, bytes]:
    request = Request(url, data=data, headers=dict(headers), method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except HTTPError as exc:
        return exc.code, exc.read()
    except URLError as exc:
        raise BrainboxError(f"Brainbox connection failed: {exc.reason}") from exc


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _safe_prefix(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")
    return cleaned[:48] or "sandbox"


def build_environment_spec(
    image: str,
    *,
    cpu: str = "4",
    memory: str = "4Gi",
    request_cpu: Optional[str] = None,
    request_memory: Optional[str] = None,
    lifecycle_minutes: int = 180,
    instance_capacity: int = 100,
    prewarm_size: int = 0,
    name_prefix: str = "patcheval",
) -> Dict[str, Any]:
    if not 3 <= lifecycle_minutes <= 1440:
        raise ValueError("lifecycle_minutes must be in range 3..1440")
    if bool(request_cpu) != bool(request_memory):
        raise ValueError("request_cpu and request_memory must be provided together")
    base: Dict[str, Any] = {
        "image": {"uri": image},
        "entrypoint": ["sleep", "inf"],
        "resources": {"cpu": cpu, "memory": memory},
        "ports": [{"containerPort": 44772, "purpose": "system service"}],
        "defaultLifecycleMinutes": lifecycle_minutes,
        "instanceCapacity": instance_capacity,
        "prewarmSize": prewarm_size,
    }
    if request_cpu and request_memory:
        base["resourceRequests"] = {"cpu": request_cpu, "memory": request_memory}
    digest = hashlib.sha256(_canonical(base).encode("utf-8")).hexdigest()[:16]
    return {"name": f"{_safe_prefix(name_prefix)}-{digest}", **base}


_IMMUTABLE_ENV_FIELDS = (
    "image",
    "entrypoint",
    "env",
    "resources",
    "resourceRequests",
    "ports",
    "volumes",
    "defaultLifecycleMinutes",
    "instanceCapacity",
    "prewarmSize",
)


class BrainboxClient:
    def __init__(
        self,
        *,
        api_base: Optional[str] = None,
        project: Optional[str] = None,
        credential: Optional[str] = None,
        timeout: float = 60.0,
        transport: Optional[Transport] = None,
    ) -> None:
        self.api_base = normalize_api_base(api_base or os.getenv("SANDBOX_API_BASE"))
        self.project = (project or os.getenv("SANDBOX_PROJECT") or DEFAULT_PROJECT).strip()
        if not self.project:
            raise ValueError("Sandbox project must not be empty")
        self.credential = credential or resolve_credential()
        self.timeout = timeout
        self.transport = transport or _default_transport

    def _redact(self, text: str) -> str:
        secrets = {self.credential}
        secrets.update(part for part in self.credential.split(":") if len(part) >= 4)
        for secret in sorted(secrets, key=len, reverse=True):
            if secret:
                text = text.replace(secret, "<redacted>")
        return text

    def _url(self, path: str, query: Optional[Mapping[str, Any]]) -> str:
        params: Dict[str, Any] = {"project": self.project}
        if query:
            params.update({key: value for key, value in query.items() if value is not None})
        return f"{self.api_base}/{path.lstrip('/')}?{urlencode(params, doseq=True)}"

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
        query: Optional[Mapping[str, Any]] = None,
        expected: Sequence[int] = (200,),
    ) -> Any:
        data = None if payload is None else (_canonical(payload) + "\n").encode("utf-8")
        headers = {
            "Accept": "application/json",
            "OPEN-SANDBOX-API-KEY": self.credential,
            "User-Agent": "pjlab-sandbox-skill/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        url = self._url(path, query)
        status, body = self.transport(method.upper(), url, headers, data, self.timeout)
        text = body.decode("utf-8", "replace")
        if status not in expected:
            detail = self._redact(text[:2000]).strip() or "<empty response>"
            raise BrainboxHTTPError(status, method.upper(), path, detail)
        if not text.strip():
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise BrainboxError(f"Brainbox {method.upper()} {path} returned invalid JSON") from exc

    def health(self) -> Dict[str, Any]:
        url = sdk_domain_from_api_base(self.api_base) + "/healthz"
        status, body = self.transport("GET", url, {"Accept": "application/json"}, None, self.timeout)
        if status != 200:
            raise BrainboxError(f"Brainbox health returned HTTP {status}")
        return json.loads(body.decode("utf-8", "replace"))

    def list_environments(self, *, keyword: Optional[str] = None, page_size: int = 200) -> Sequence[Dict[str, Any]]:
        if not 1 <= page_size <= 200:
            raise ValueError("page_size must be in range 1..200")
        items = []
        page = 1
        while True:
            response = self.request(
                "GET",
                "/sandbox-environments",
                query={"keyword": keyword, "page": page, "pageSize": page_size},
            )
            if not isinstance(response, Mapping):
                raise BrainboxError("Brainbox environment list response must be an object")
            page_items = response.get("items") or []
            if not isinstance(page_items, list):
                raise BrainboxError("Brainbox environment list items must be an array")
            items.extend(page_items)
            pagination = response.get("pagination") or {}
            has_next = bool(pagination.get("hasNextPage")) if isinstance(pagination, Mapping) else False
            if not has_next:
                return items
            page += 1
            if page > 10000:
                raise BrainboxError("Brainbox environment pagination exceeded 10000 pages")

    @staticmethod
    def _same_environment(existing: Mapping[str, Any], requested: Mapping[str, Any]) -> bool:
        def normalized(field: str, value: Any, record: Mapping[str, Any]) -> Any:
            if field == "image" and isinstance(value, dict):
                return {"uri": value.get("uri")}
            if field in {"env", "volumes"}:
                return value or ({} if field == "env" else [])
            if field == "resourceRequests":
                return value or record.get("resources")
            if field == "ports":
                return [
                    {"containerPort": item.get("containerPort"), "purpose": item.get("purpose")}
                    for item in (value or [])
                ]
            return value

        for field in _IMMUTABLE_ENV_FIELDS:
            left = normalized(field, existing.get(field), existing)
            right = normalized(field, requested.get(field), requested)
            if left is None and right is None:
                continue
            if left != right:
                return False
        return True

    def ensure_environment(self, spec: Mapping[str, Any]) -> EnsureEnvironmentResult:
        name = str(spec.get("name") or "")
        if not name:
            raise ValueError("Environment spec requires name")

        def find_existing() -> Optional[EnsureEnvironmentResult]:
            matches = [item for item in self.list_environments(keyword=name) if item.get("name") == name]
            if len(matches) > 1:
                raise BrainboxError(f"Multiple environments have the exact name {name!r}")
            if not matches:
                return None
            if not self._same_environment(matches[0], spec):
                raise BrainboxError(f"Existing environment {name!r} has incompatible immutable fields")
            return EnsureEnvironmentResult(dict(matches[0]), False)

        existing = find_existing()
        if existing:
            return existing
        try:
            created = self.request("POST", "/sandbox-environments", payload=spec, expected=(201,))
        except BrainboxHTTPError as exc:
            if exc.status != 409:
                raise
            for attempt in range(3):
                existing = find_existing()
                if existing:
                    return existing
                if attempt < 2:
                    time.sleep(0.2 * (attempt + 1))
            raise exc
        return EnsureEnvironmentResult(dict(created), True)

    def delete_environment(self, environment_id: str) -> None:
        self.request("DELETE", f"/sandbox-environments/{environment_id}", expected=(204,))

    def create_sandbox(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        return dict(self.request("POST", "/sandboxes", payload=payload, expected=(202,)))

    def get_sandbox(self, sandbox_id: str) -> Dict[str, Any]:
        return dict(self.request("GET", f"/sandboxes/{sandbox_id}"))

    def list_sandboxes(self, **filters: Any) -> Sequence[Dict[str, Any]]:
        query = {"page": 1, "pageSize": 100, **filters}
        response = self.request("GET", "/sandboxes", query=query)
        return response.get("items") or []

    def stop_sandbox(self, sandbox_id: str) -> None:
        self.request("POST", f"/sandboxes/{sandbox_id}/stop", expected=(204,))

    def delete_sandbox(self, sandbox_id: str) -> None:
        self.request("DELETE", f"/sandboxes/{sandbox_id}", expected=(204,))

    def patch_lifecycle(self, sandbox_id: str, lifecycle_minutes: int, mode: str = "set") -> Dict[str, Any]:
        if not 3 <= lifecycle_minutes <= 1440:
            raise ValueError("lifecycle_minutes must be in range 3..1440")
        if mode not in {"set", "extend"}:
            raise ValueError("mode must be set or extend")
        return dict(
            self.request(
                "PATCH",
                f"/sandboxes/{sandbox_id}/lifecycle",
                payload={"lifecycleMinutes": lifecycle_minutes, "mode": mode},
            )
        )

    def renew_expiration(self, sandbox_id: str, expires_at: str) -> Dict[str, Any]:
        if not expires_at.strip():
            raise ValueError("expires_at must not be empty")
        return dict(
            self.request(
                "POST",
                f"/sandboxes/{sandbox_id}/renew-expiration",
                payload={"expiresAt": expires_at},
            )
        )

    def wait_sandbox(self, sandbox_id: str, timeout: float = 300.0, interval: float = 2.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        terminal = {"failed", "stopped", "terminated", "expired", "error"}
        while True:
            info = self.get_sandbox(sandbox_id)
            status = info.get("status")
            state = status.get("state") if isinstance(status, dict) else status
            state = str(info.get("runState") or state or "").lower()
            if state in {"running", "ready"}:
                return info
            if state in terminal:
                raise BrainboxError(f"Sandbox {sandbox_id} entered terminal state {state}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for sandbox {sandbox_id}; last state={state or 'unknown'}")
            time.sleep(interval)


def redact_response(value: Any) -> Any:
    """Remove access tokens before CLI serialization."""
    if isinstance(value, dict):
        secret_keys = {"accesstoken", "apikey", "authorization", "password", "secret", "token"}
        return {
            key: (
                "<redacted>"
                if re.sub(r"[^a-z0-9]", "", str(key).lower()) in secret_keys
                else redact_response(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_response(item) for item in value]
    return value
