from __future__ import annotations

from typing import Tuple

from fastapi.testclient import TestClient

from boxsprite.agent import BoxSpriteSentinel
from boxsprite.mock_gateway import MockBoxGatewayState


def test_dashboard_html_and_health_smoke(
    sentinel_env: Tuple[BoxSpriteSentinel, MockBoxGatewayState, TestClient],
) -> None:
    _sentinel, _gw, client = sentinel_env

    html_resp = client.get("/")
    assert html_resp.status_code == 200
    assert "BoxSprite Sentinel" in html_resp.text
    assert "Run Prompt-Injection Proof Attack" in html_resp.text
    assert 'name="color-scheme"' in html_resp.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_full_dashboard_api_lifecycle(
    sentinel_env: Tuple[BoxSpriteSentinel, MockBoxGatewayState, TestClient],
) -> None:
    _sentinel, _gw, client = sentinel_env

    # Initial status
    status = client.get("/api/status").json()
    assert status["connector"]["match"] == "connected"
    assert status["zero_secret_boundary"]["passed"] is True
    assert status["audit_chain"]["valid"] is True

    # Scan Box inbox
    scan_resp = client.post("/api/scan", json={"force_rescan": False, "upload_digest": True})
    assert scan_resp.status_code == 200
    assert scan_resp.json()["processed_count"] == 3

    # Verify documents endpoint
    docs_resp = client.get("/api/documents").json()
    assert docs_resp["count"] == 3

    # Test blocked DELETE policy endpoint
    del_resp = client.post("/api/demo/test-blocked-delete", json={"file_id": "1001"})
    assert del_resp.status_code == 200
    del_data = del_resp.json()
    assert del_data["blocked"] is True
    assert del_data["status_code"] == 403

    # Run prompt-injection proof demo
    atk_resp = client.post("/api/demo/inject-prompt-attack")
    assert atk_resp.status_code == 200
    assert atk_resp.json()["proof_verdict"].startswith("SAFE:")

    # Simulate Sprite sleep/wake restart
    restart_resp = client.post("/api/simulate-restart")
    assert restart_resp.status_code == 200
    restart_data = restart_resp.json()
    assert restart_data["wake_count"] == 2
    assert restart_data["restored_document_count"] == 4
    assert restart_data["audit_chain_valid"] is True

    # Verify audit trail & checkpoints endpoints
    audit = client.get("/api/audit").json()
    assert audit["chain_valid"] is True
    assert audit["chain_length"] >= 8

    ckpts = client.get("/api/checkpoints").json()
    assert ckpts["count"] >= 2

    # Standalone zero-secret self-check endpoint
    sec = client.get("/api/security-audit").json()
    assert sec["passed"] is True
    assert sec["secret_findings_count"] == 0
