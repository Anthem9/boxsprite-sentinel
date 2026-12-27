from __future__ import annotations

from pathlib import Path
from typing import Iterator, Tuple

import httpx
import pytest
from fastapi.testclient import TestClient

from boxsprite.agent import BoxSpriteSentinel
from boxsprite.app import create_sentinel_app
from boxsprite.box_client import BoxConnectorClient
from boxsprite.config import SentinelConfig
from boxsprite.mock_gateway import MockBoxGatewayState, create_mock_box_gateway_app
from boxsprite.store import SentinelStore


@pytest.fixture()
def mock_gateway_bundle() -> Iterator[Tuple[MockBoxGatewayState, httpx.Client]]:
    """In-process ASGI TestClient for the realistic Local Mock Fly Sprites Box Gateway."""
    gw_state = MockBoxGatewayState(connection_id="conn_box_test")
    gw_app = create_mock_box_gateway_app(gw_state)
    with TestClient(gw_app, base_url="http://sprite.internal") as client:
        yield gw_state, client


@pytest.fixture()
def box_client(mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client]) -> Iterator[BoxConnectorClient]:
    _state, http_client = mock_gateway_bundle
    client = BoxConnectorClient(
        base_url="",
        gateway_origin="http://sprite.internal",
        retry_base_delay=0.01,
        max_retries=3,
        http_client=http_client,
    )
    yield client
    client.close()


@pytest.fixture()
def sentinel_env(
    tmp_path: Path,
    mock_gateway_bundle: Tuple[MockBoxGatewayState, httpx.Client],
) -> Iterator[Tuple[BoxSpriteSentinel, MockBoxGatewayState, TestClient]]:
    gw_state, gw_http = mock_gateway_bundle
    db_path = str(tmp_path / "sentinel.db")
    cfg = SentinelConfig(
        box_connector_base_url="",
        gateway_origin="http://sprite.internal",
        box_inbox_folder_id="0",
        box_digest_folder_id="0",
        db_path=db_path,
        sprite_name="boxsprite-test-sprite",
        workspace_root=str(tmp_path),
    )
    box_client = BoxConnectorClient(
        base_url="",
        gateway_origin="http://sprite.internal",
        retry_base_delay=0.01,
        max_retries=3,
        http_client=gw_http,
    )
    store = SentinelStore(db_path)
    sentinel = BoxSpriteSentinel(cfg, box_client=box_client, store=store)
    app = create_sentinel_app(sentinel=sentinel, config=cfg, mock_gateway_client=gw_http)
    with TestClient(app) as api_client:
        yield sentinel, gw_state, api_client
    sentinel.close()
