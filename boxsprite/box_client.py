from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from .config import (
    BOX_CONNECTOR_MAX_DOWNLOAD_BYTES,
    BOX_CONNECTOR_MAX_UPLOAD_BYTES,
    SPRITES_V2_GATEWAY_ORIGIN,
)


class BoxConnectorError(RuntimeError):
    """Base error for Box Sprites Connector gateway interactions."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        response_body: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class BoxConnectorPolicyDenied(BoxConnectorError):
    """Raised when the Fly Sprites Box Connector denies an endpoint or Sprite."""


class BoxConnectorNotConfigured(BoxConnectorError):
    """Raised when no active Box connector is connected to this Sprite."""


@dataclass
class ConnectorDiscoveryResult:
    match: str  # connected | restricted | available | none
    provider: str
    connection_id: Optional[str] = None
    gateway_base_url: Optional[str] = None
    account_name: Optional[str] = None
    access_reason: Optional[str] = None
    setup_url: Optional[str] = None
    usage_snippet: Optional[str] = None


class BoxConnectorClient:
    """Connector-aware Box REST API v2.0 client for Fly.io Sprites.

    Security invariant:
      This client NEVER accepts or sends an ``Authorization`` header.
      All requests target the Fly Sprites Box Connector gateway URL
      (e.g. ``http://sprite.internal/v1/gateway/box/<connection_id>/...``),
      which authenticates the Sprite out-of-band and injects the Box OAuth
      token outside the Sprite's memory and filesystem.
    """

    def __init__(
        self,
        base_url: str = "",
        gateway_origin: str = SPRITES_V2_GATEWAY_ORIGIN,
        timeout: float = 15.0,
        max_retries: int = 3,
        retry_base_delay: float = 0.25,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self._explicit_base_url = base_url.rstrip("/")
        self.gateway_origin = gateway_origin.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.retry_base_delay = retry_base_delay
        self._external_client = http_client is not None
        # Disable proxy env inheritance for internal/local gateways (sprite.internal / 127.0.0.1)
        effective_target = self._explicit_base_url or self.gateway_origin
        is_internal = any(
            host in effective_target for host in ("sprite.internal", "127.0.0.1", "localhost")
        )
        self._client = http_client or httpx.Client(timeout=timeout, trust_env=not is_internal)
        self._discovered_base_url: Optional[str] = None
        self._last_discovery: Optional[ConnectorDiscoveryResult] = None
        self.last_request_headers: Dict[str, str] = {}
        self.request_count: int = 0

    def close(self) -> None:
        if not self._external_client:
            self._client.close()

    @property
    def base_url(self) -> str:
        if self._explicit_base_url:
            return self._explicit_base_url
        if self._discovered_base_url:
            return self._discovered_base_url
        discovery = self.discover_box_connector()
        if discovery.match == "connected" and discovery.gateway_base_url:
            self._discovered_base_url = discovery.gateway_base_url.rstrip("/")
            return self._discovered_base_url
        raise BoxConnectorNotConfigured(
            f"Box Sprites Connector not connected (match={discovery.match}, "
            f"reason={discovery.access_reason or discovery.setup_url or 'unavailable'})"
        )

    def discover_box_connector(self) -> ConnectorDiscoveryResult:
        """Query Fly Sprites 2 ``GET /v1/gateway/list`` to discover an authorized Box connector."""
        if self._explicit_base_url:
            # Also try /v1/gateway/list if gateway_origin matches, else synthesize connected state
            conn_id = self._explicit_base_url.rsplit("/", 1)[-1] or "conn_box"
            result = ConnectorDiscoveryResult(
                match="connected",
                provider="box",
                connection_id=conn_id,
                gateway_base_url=self._explicit_base_url,
                account_name="Configured Box Connector",
                usage_snippet=f"curl -sS {self._explicit_base_url}/2.0/folders/0/items",
            )
            self._last_discovery = result
            return result

        url = f"{self.gateway_origin}/v1/gateway/list"
        resp = self._client.get(url, headers={"Accept": "application/json"})
        if resp.status_code != 200:
            raise BoxConnectorError(
                f"Gateway discovery failed with HTTP {resp.status_code}",
                status_code=resp.status_code,
                response_body=resp.text,
            )
        payload = resp.json()
        for conn in payload.get("connections", []):
            if str(conn.get("provider", "")).lower() == "box":
                gw_url = str(conn.get("gateway_base_url", "")).rstrip("/")
                result = ConnectorDiscoveryResult(
                    match="connected",
                    provider="box",
                    connection_id=conn.get("id") or conn.get("connection_id"),
                    gateway_base_url=gw_url,
                    account_name=conn.get("provider_account_name") or conn.get("account_name"),
                    usage_snippet=conn.get("usage_snippet"),
                )
                self._discovered_base_url = gw_url
                self._last_discovery = result
                return result

        for restricted in payload.get("restricted", []):
            if str(restricted.get("provider", "")).lower() == "box":
                result = ConnectorDiscoveryResult(
                    match="restricted",
                    provider="box",
                    connection_id=restricted.get("id"),
                    access_reason=restricted.get("access_reason")
                    or "Connection denies this Sprite by policy",
                    setup_url=restricted.get("manage_url"),
                )
                self._last_discovery = result
                return result

        for avail in payload.get("available", []):
            if str(avail.get("provider", "")).lower() == "box":
                result = ConnectorDiscoveryResult(
                    match="available",
                    provider="box",
                    setup_url=avail.get("setup_url"),
                )
                self._last_discovery = result
                return result

        result = ConnectorDiscoveryResult(match="none", provider="box")
        self._last_discovery = result
        return result

    def _build_url(self, api_path: str) -> str:
        clean_path = api_path if api_path.startswith("/") else f"/{api_path}"
        return f"{self.base_url}{clean_path}"

    def _request(
        self,
        method: str,
        api_path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        files: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        req_headers = dict(headers or {})
        # Hard security invariant: never transmit an Authorization header from the Sprite
        for key in list(req_headers.keys()):
            if key.lower() == "authorization":
                raise BoxConnectorError(
                    "Security violation: Sprite must never attach an Authorization header; "
                    "credentials belong exclusively to the Fly Sprites Box Connector."
                )
        req_headers.setdefault("Accept", "application/json")
        req_headers.setdefault("User-Agent", "BoxSprite-Sentinel/0.1.0")
        self.last_request_headers = dict(req_headers)

        url = self._build_url(api_path)
        attempt = 0
        while True:
            self.request_count += 1
            resp = self._client.request(
                method,
                url,
                params=params,
                json=json_body,
                files=files,
                headers=req_headers,
            )

            if resp.status_code == 429 or resp.status_code in (502, 503, 504):
                if attempt < self.max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = self.retry_base_delay * (2**attempt)
                    if retry_after is not None:
                        try:
                            delay = min(float(retry_after), max(self.retry_base_delay * 4, 2.0))
                        except ValueError:
                            pass
                    time.sleep(delay)
                    attempt += 1
                    continue

            if resp.status_code == 403:
                raise BoxConnectorPolicyDenied(
                    f"Box Connector policy denied {method} {api_path}: {resp.text}",
                    status_code=403,
                    response_body=resp.text,
                )
            if resp.status_code >= 400:
                raise BoxConnectorError(
                    f"Box Connector API error {resp.status_code} on {method} {api_path}: {resp.text}",
                    status_code=resp.status_code,
                    response_body=resp.text,
                )
            return resp

    # --- Official Box REST API v2.0 operations proxied through Fly Sprites Connector ---

    def list_folder_items(
        self,
        folder_id: str = "0",
        limit: int = 100,
        offset: int = 0,
        fields: str = "id,type,name,etag,sha1,size,modified_at",
    ) -> Dict[str, Any]:
        resp = self._request(
            "GET",
            f"/2.0/folders/{quote(str(folder_id), safe='')}/items",
            params={"limit": limit, "offset": offset, "fields": fields},
        )
        return resp.json()

    def get_file_info(self, file_id: str) -> Dict[str, Any]:
        resp = self._request("GET", f"/2.0/files/{quote(str(file_id), safe='')}")
        return resp.json()

    def get_file_metadata(self, file_id: str) -> Dict[str, Any]:
        resp = self._request("GET", f"/2.0/files/{quote(str(file_id), safe='')}/metadata")
        return resp.json()

    def download_file_content(self, file_id: str) -> Tuple[bytes, str]:
        resp = self._request(
            "GET",
            f"/2.0/files/{quote(str(file_id), safe='')}/content",
            headers={"Accept": "*/*"},
        )
        raw = resp.content
        if len(raw) > BOX_CONNECTOR_MAX_DOWNLOAD_BYTES:
            raise BoxConnectorError(
                f"Download exceeded Box Connector 64 MiB limit ({len(raw)} bytes)"
            )
        content_type = resp.headers.get("Content-Type", "application/octet-stream")
        return raw, content_type

    def upload_file(
        self,
        folder_id: str,
        filename: str,
        content: bytes,
        content_type: str = "text/markdown",
    ) -> Dict[str, Any]:
        if len(content) > BOX_CONNECTOR_MAX_UPLOAD_BYTES:
            raise BoxConnectorError(
                f"Upload exceeded Box Connector 50 MiB limit ({len(content)} bytes)"
            )
        attributes = json.dumps({"name": filename, "parent": {"id": str(folder_id)}})
        # Box & Fly Sprites Box Connector require `attributes` strictly before `file`.
        files = [
            ("attributes", (None, attributes, "application/json")),
            ("file", (filename, content, content_type)),
        ]
        try:
            resp = self._request("POST", "/upload/files/content", files=files)
            return resp.json()
        except BoxConnectorError as exc:
            if exc.status_code == 409 and exc.response_body:
                try:
                    err_data = json.loads(exc.response_body)
                    conflicts = err_data.get("context_info", {}).get("conflicts")
                    conflict_obj = (
                        conflicts[0] if isinstance(conflicts, list) and conflicts else conflicts
                    )
                    conflict_id = (
                        str(conflict_obj.get("id", "")) if isinstance(conflict_obj, dict) else ""
                    )
                except Exception:
                    conflict_id = ""
                if conflict_id:
                    replace_files = [("file", (filename, content, content_type))]
                    replace_resp = self._request(
                        "POST",
                        f"/upload/files/{quote(conflict_id, safe='')}/content",
                        files=replace_files,
                    )
                    return replace_resp.json()
            raise

    def create_comment(self, file_id: str, message: str) -> Dict[str, Any]:
        body = {
            "item": {"id": str(file_id), "type": "file"},
            "message": message,
        }
        resp = self._request("POST", "/2.0/comments", json_body=body)
        return resp.json()

    def create_task(
        self,
        file_id: str,
        message: str,
        due_at: Optional[str] = None,
        action: str = "review",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "item": {"id": str(file_id), "type": "file"},
            "action": action,
            "message": message,
        }
        if due_at:
            body["due_at"] = due_at
        resp = self._request("POST", "/2.0/tasks", json_body=body)
        return resp.json()

    def attempt_delete_file(self, file_id: str) -> Dict[str, Any]:
        """Attempt DELETE /2.0/files/{id}.

        Per Fly.io's official Box Connector policy, deletion is NOT forwarded
        and must return HTTP 403 (BoxConnectorPolicyDenied).
        """
        resp = self._request("DELETE", f"/2.0/files/{quote(str(file_id), safe='')}")
        return resp.json()
