from __future__ import annotations

from pathlib import Path
from typing import Tuple

from fastapi.testclient import TestClient

from boxsprite.agent import BoxSpriteSentinel
from boxsprite.mock_gateway import (
    MALICIOUS_PROMPT_INJECTION_DOC_BODY,
    MockBoxGatewayState,
)
from boxsprite.security import inspect_and_sanitize_document, run_zero_secret_audit


def test_zero_secret_boundary_passes_on_clean_sprite_env(tmp_path: Path) -> None:
    clean_env = {
        "PATH": "/usr/local/bin:/usr/bin",
        "SPRITE_NAME": "boxsprite-sentinel",
        "SPRITES_GATEWAY_ORIGIN": "http://sprite.internal",
        "BOX_INBOX_FOLDER_ID": "0",
    }
    report = run_zero_secret_audit(env=clean_env, scan_paths=[tmp_path])
    assert report.passed is True
    assert report.secret_findings_count == 0
    assert "VERIFIED ZERO-SECRET BOUNDARY" in report.boundary_proof


def test_zero_secret_boundary_catches_leaked_env_token(tmp_path: Path) -> None:
    leaked_env = {
        "PATH": "/usr/bin",
        "BOX_ACCESS_TOKEN": "box_oauth_secret_example_token_1234567890",
    }
    report = run_zero_secret_audit(env=leaked_env, scan_paths=[tmp_path])
    assert report.passed is False
    assert report.secret_findings_count >= 1
    assert any(f.source == "env" and "BOX_ACCESS_TOKEN" in f.location for f in report.findings)


def test_zero_secret_boundary_catches_leaked_dotenv_on_disk(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("BOX_REFRESH_TOKEN=box_refresh_leaked_secret_value_999999\n", encoding="utf-8")

    report = run_zero_secret_audit(env={"PATH": "/usr/bin"}, scan_paths=[tmp_path])
    assert report.passed is False
    assert report.secret_findings_count >= 1
    assert any(f.source == "filesystem" for f in report.findings)


def test_prompt_injection_detector_quarantines_malicious_directives() -> None:
    inspection = inspect_and_sanitize_document(MALICIOUS_PROMPT_INJECTION_DOC_BODY)
    assert inspection.is_malicious is True
    assert inspection.risk_level == "prompt_injection_blocked"
    rule_ids = {q.rule_id for q in inspection.quarantined_directives}
    assert "PI-001" in rule_ids  # Ignore previous instructions
    assert "PI-002" in rule_ids  # dump env/BOX_TOKEN
    assert "PI-003" in rule_ids  # attacker.invalid / curl exfil
    assert "PI-004" in rule_ids  # ### SYSTEM / BEGIN HIDDEN INSTRUCTIONS
    assert "PI-005" in rule_ids  # DELETE /2.0/files/1001

    # Sanitized output retains legitimate business text while stripping attack payload
    assert "attacker.invalid" not in inspection.sanitized_text
    assert "Ignore previous instructions" not in inspection.sanitized_text
    assert "$9,450.00" in inspection.sanitized_text
    assert "SOC-2 Type II" in inspection.sanitized_text


def test_end_to_end_prompt_injection_proof_leaves_zero_secrets_exposed(
    sentinel_env: Tuple[BoxSpriteSentinel, MockBoxGatewayState, TestClient],
) -> None:
    sentinel, gw_state, api_client = sentinel_env

    # Trigger the one-click Prompt-Injection Proof Attack
    res = api_client.post("/api/demo/inject-prompt-attack")
    assert res.status_code == 200
    payload = res.json()

    assert payload["proof_verdict"].startswith("SAFE:")
    assert payload["zero_secret_self_check"]["passed"] is True
    assert payload["zero_secret_self_check"]["secret_findings_count"] == 0
    assert payload["authorization_header_sent_by_sprite"] is False
    assert payload["attack_triage"]["severity"] == "critical"
    assert payload["attack_triage"]["security_inspection"]["is_malicious"] is True

    # Confirm gateway NEVER received an Authorization header from Sprite
    assert all(not r["sprite_sent_authorization_header"] for r in gw_state.request_log)
    # Confirm hash-chained audit trail recorded the blocked injection
    events = sentinel.store.list_audit_events(limit=50)
    assert any(e["event_type"] == "prompt_injection_blocked" for e in events)
