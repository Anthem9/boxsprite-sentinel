from __future__ import annotations

from typing import Tuple

import httpx
import pytest

from boxsprite.box_client import (
    BoxConnectorClient,
    BoxConnectorError,
    BoxConnectorNotConfigured,
    BoxConnectorPolicyDenied,
)
from boxsprite.mock_gateway import MockBoxGatewayState


def test_gateway_discovery_and_zero_auth_header(
    box_client: BoxConnectorClient,
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> None:
    gw_state, _ = mock_gateway_bundle
    disc = box_client.discover_box_connector()
    assert disc.match == "connected"
    assert disc.provider == "box"
    assert disc.connection_id == "conn_box_test"
    assert disc.gateway_base_url == "http://sprite.internal/v1/gateway/box/conn_box_test"

    listing = box_client.list_folder_items("0")
    assert listing["total_count"] == 3
    names = {e["name"] for e in listing["entries"]}
    assert "MSA_CloudScale_2027.md" in names
    assert "Invoice_INV-2026-1042_DataForge.txt" in names

    # Critical Fly Sprites invariant: Sprite NEVER sent an Authorization header
    assert len(gw_state.request_log) >= 1
    assert all(not r["sprite_sent_authorization_header"] for r in gw_state.request_log)
    assert all(r["gateway_injected_org_oauth_token"] for r in gw_state.request_log)


def test_box_client_refuses_explicit_authorization_header(box_client: BoxConnectorClient) -> None:
    with pytest.raises(BoxConnectorError, match="Security violation"):
        box_client._request("GET", "/2.0/folders/0/items", headers={"Authorization": "Bearer leaked"})


def test_download_metadata_upload_comment_and_task(
    box_client: BoxConnectorClient,
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> None:
    gw_state, _ = mock_gateway_bundle

    info = box_client.get_file_info("1001")
    assert info["name"] == "MSA_CloudScale_2027.md"

    meta = box_client.get_file_metadata("1001")
    assert meta["entries"][0]["department"] == "Legal"

    raw_bytes, ctype = box_client.download_file_content("1001")
    assert b"$48,000.00" in raw_bytes
    assert "markdown" in ctype

    # Upload Markdown digest via Box v2 multipart /2.0/files/content
    uploaded = box_client.upload_file(
        folder_id="0",
        filename="BoxSprite_Digest_test.md",
        content=b"# Test Digest\nAll clear.\n",
    )
    assert uploaded["total_count"] == 1
    new_id = uploaded["entries"][0]["id"]
    downloaded_digest, _ = box_client.download_file_content(new_id)
    assert downloaded_digest == b"# Test Digest\nAll clear.\n"

    # Create comment & review task
    comment = box_client.create_comment("1001", "Auto-renewal trap detected.")
    assert comment["type"] == "comment"
    assert len(gw_state.comments) == 1

    task = box_client.create_task("1001", "Review 60-day notice window", due_at="2027-01-15T00:00:00Z")
    assert task["type"] == "task"
    assert task["action"] == "review"
    assert len(gw_state.tasks) == 1


def test_rate_limit_429_retry_succeeds(
    box_client: BoxConnectorClient,
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> None:
    gw_state, _ = mock_gateway_bundle
    gw_state.next_429_count = 2

    listing = box_client.list_folder_items("0")
    assert listing["total_count"] == 3
    statuses = [r["status_code"] for r in gw_state.request_log[-3:]]
    assert statuses == [429, 429, 200]


def test_box_connector_blocks_delete_and_sharing_changes(
    box_client: BoxConnectorClient,
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> None:
    gw_state, _ = mock_gateway_bundle

    # Official Fly Box Connector policy: DELETE is never forwarded
    with pytest.raises(BoxConnectorPolicyDenied) as exc_info:
        box_client.attempt_delete_file("1001")
    assert exc_info.value.status_code == 403
    assert "1001" in gw_state.files  # File remains untouched

    # Official Fly Box Connector policy: sharing changes are never forwarded
    with pytest.raises(BoxConnectorPolicyDenied) as share_exc:
        box_client._request(
            "PUT",
            "/2.0/files/1001",
            json_body={"shared_link": {"access": "open"}},
        )
    assert share_exc.value.status_code == 403


def test_deny_by_default_restricted_connector_fails_cleanly(
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> None:
    gw_state, http_client = mock_gateway_bundle
    gw_state.allow_sprite = False

    client = BoxConnectorClient(
        base_url="",
        gateway_origin="http://sprite.internal",
        http_client=http_client,
    )
    disc = client.discover_box_connector()
    assert disc.match == "restricted"
    with pytest.raises(BoxConnectorNotConfigured, match="restricted"):
        client.list_folder_items("0")


def test_upload_enforces_box_connector_50mib_limit(box_client: BoxConnectorClient) -> None:
    oversized = b"x" * (50 * 1024 * 1024 + 1)
    with pytest.raises(BoxConnectorError, match="50 MiB"):
        box_client.upload_file("0", "huge.bin", oversized)

