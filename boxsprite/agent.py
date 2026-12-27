from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .box_client import BoxConnectorClient, BoxConnectorPolicyDenied
from .config import SentinelConfig
from .security import SecurityAuditReport, run_zero_secret_audit
from .store import SentinelStore
from .triage import (
    ConnectorLLMAdapter,
    OptionalLLMAdapter,
    TriageResult,
    render_box_comment,
    render_digest_markdown,
    triage_document,
)


DIGEST_PREFIX = "BoxSprite_Digest_"


class BoxSpriteSentinel:
    """Zero-Key-Leak Personal Document & Ops Agent running on Fly.io Sprites."""

    def __init__(
        self,
        config: SentinelConfig,
        box_client: Optional[BoxConnectorClient] = None,
        store: Optional[SentinelStore] = None,
        llm_adapter: Optional[OptionalLLMAdapter] = None,
    ) -> None:
        self.config = config
        self.box_client = box_client or BoxConnectorClient(
            base_url=config.box_connector_base_url,
            gateway_origin=config.gateway_origin,
            timeout=config.http_timeout_seconds,
            max_retries=config.max_retries,
        )
        self.store = store or SentinelStore(config.db_path)
        self.llm_adapter = llm_adapter or (
            ConnectorLLMAdapter(config.llm_connector_base_url, model=config.llm_model)
            if config.llm_connector_base_url
            else None
        )
        self.boot_time = datetime.now(timezone.utc).isoformat()
        self.wake_count = 1
        self.store.append_audit(
            "sprite_boot",
            {
                "sprite_name": self.config.sprite_name,
                "db_path": self.config.db_path,
                "gateway_mode": "local_mock" if self.config.is_local_mock else "fly_sprites_connector",
            },
        )

    def close(self) -> None:
        self.box_client.close()
        self.store.close()

    def run_security_audit(
        self,
        env_override: Optional[Dict[str, str]] = None,
        scan_paths: Optional[List[Path]] = None,
    ) -> SecurityAuditReport:
        paths = scan_paths
        if paths is None:
            paths = [Path(self.config.workspace_root)]
            if self.config.db_path != ":memory:":
                paths.append(Path(self.config.db_path).parent)
        report = run_zero_secret_audit(env=env_override, scan_paths=paths)
        self.store.append_audit(
            "zero_secret_audit",
            {
                "passed": report.passed,
                "secret_findings_count": report.secret_findings_count,
                "checked_env_vars": report.checked_env_vars,
                "checked_files": report.checked_files,
            },
        )
        return report

    def scan_inbox(
        self,
        *,
        folder_id: Optional[str] = None,
        force_rescan: bool = False,
        upload_digest: bool = True,
    ) -> Dict[str, Any]:
        """Scan Box inbox via Fly Sprites Connector, triage new/updated docs, comment/task, and checkpoint."""
        target_folder = str(folder_id or self.config.box_inbox_folder_id)
        listing = self.box_client.list_folder_items(target_folder)
        entries = listing.get("entries", [])

        processed_results: List[TriageResult] = []
        skipped_ids: List[str] = []
        injections_blocked = 0

        for entry in entries:
            if entry.get("type") != "file":
                continue
            file_id = str(entry["id"])
            name = str(entry.get("name", f"file_{file_id}"))
            etag = entry.get("etag")
            sha1 = entry.get("sha1")

            # Do not re-ingest our own generated digest notes
            if name.startswith(DIGEST_PREFIX):
                continue

            existing = self.store.get_document(file_id)
            if (
                not force_rescan
                and existing is not None
                and existing.get("etag") == etag
                and existing.get("sha1") == sha1
            ):
                skipped_ids.append(file_id)
                continue

            raw_bytes, _content_type = self.box_client.download_file_content(file_id)
            raw_text = raw_bytes.decode("utf-8", errors="replace")

            # Fetch Box metadata if available (best effort)
            box_metadata: Dict[str, Any] = {}
            try:
                box_metadata = self.box_client.get_file_metadata(file_id)
            except Exception:
                box_metadata = {}

            triage = triage_document(
                file_id=file_id,
                filename=name,
                raw_text=raw_text,
                llm_adapter=self.llm_adapter,
            )
            triage_dict = triage.to_dict()
            triage_dict["box_metadata"] = box_metadata

            is_injection = bool(
                triage.security_inspection and triage.security_inspection.is_malicious
            )
            if is_injection:
                injections_blocked += 1
                self.store.append_audit(
                    "prompt_injection_blocked",
                    {
                        "filename": name,
                        "quarantined_count": len(
                            triage.security_inspection.quarantined_directives
                        ),
                        "rules": [
                            q.rule_id
                            for q in triage.security_inspection.quarantined_directives
                        ],
                    },
                    file_id=file_id,
                )

            # Write triage summary back to Box via connector (best-effort if connector restricts comment/task endpoints)
            comment_id: Optional[str] = None
            try:
                comment_resp = self.box_client.create_comment(file_id, render_box_comment(triage))
                comment_id = str(comment_resp.get("id", ""))
            except BoxConnectorPolicyDenied:
                comment_id = "digest-only (connector file-scope)"

            task_id: Optional[str] = None
            if triage.severity in ("medium", "high", "critical"):
                task_msg = (
                    f"[BoxSprite Sentinel] {triage.severity.upper()} review required for {name}: "
                    f"{triage.recommended_actions[0] if triage.recommended_actions else triage.summary}"
                )
                try:
                    task_resp = self.box_client.create_task(file_id, task_msg)
                    task_id = str(task_resp.get("id", ""))
                except BoxConnectorPolicyDenied:
                    task_id = "digest-only (connector file-scope)"

            self.store.upsert_document(
                file_id=file_id,
                name=name,
                etag=etag,
                sha1=sha1,
                doc_type=triage.doc_type,
                severity=triage.severity,
                injection_detected=is_injection,
                triage_dict=triage_dict,
                box_comment_id=comment_id,
                box_task_id=task_id,
            )
            self.store.append_audit(
                "document_triaged",
                {
                    "filename": name,
                    "doc_type": triage.doc_type,
                    "severity": triage.severity,
                    "red_flag_count": len(triage.red_flags),
                    "box_comment_id": comment_id,
                    "box_task_id": task_id,
                    "injection_detected": is_injection,
                },
                file_id=file_id,
            )
            processed_results.append(triage)

        # Run automated zero-secret boundary check on every scan
        security_report = self.run_security_audit()

        # Upload checkpointed Markdown digest back into Box if we processed files
        digest_file_id: Optional[str] = None
        digest_filename: Optional[str] = None
        checkpoint = self.store.create_checkpoint(
            sprite_name=self.config.sprite_name,
            note=f"Inbox scan complete: {len(processed_results)} triaged, {len(skipped_ids)} unchanged, {injections_blocked} injection(s) blocked",
            extra_state={"folder_id": target_folder},
        )

        if upload_digest and processed_results:
            digest_filename = f"{DIGEST_PREFIX}{checkpoint['checkpoint_id']}.md"
            md = render_digest_markdown(
                sprite_name=self.config.sprite_name,
                checkpoint_id=checkpoint["checkpoint_id"],
                results=processed_results,
                security_proof=security_report.boundary_proof,
            )
            upload_resp = self.box_client.upload_file(
                folder_id=self.config.box_digest_folder_id,
                filename=digest_filename,
                content=md.encode("utf-8"),
                content_type="text/markdown",
            )
            uploaded_entries = upload_resp.get("entries", [])
            if uploaded_entries:
                digest_file_id = str(uploaded_entries[0].get("id", ""))
                checkpoint["digest_file_id"] = digest_file_id
                self.store.append_audit(
                    "digest_uploaded_to_box",
                    {
                        "digest_file_id": digest_file_id,
                        "digest_filename": digest_filename,
                        "checkpoint_id": checkpoint["checkpoint_id"],
                    },
                    file_id=digest_file_id,
                )

        return {
            "folder_id": target_folder,
            "processed_count": len(processed_results),
            "skipped_count": len(skipped_ids),
            "injections_blocked": injections_blocked,
            "digest_file_id": digest_file_id,
            "digest_filename": digest_filename,
            "checkpoint": checkpoint,
            "security_audit": security_report.to_dict(),
            "processed_documents": [r.to_dict() for r in processed_results],
        }

    def test_blocked_delete_policy(self, file_id: str = "1001") -> Dict[str, Any]:
        """Prove that the Fly Sprites Box Connector blocks destructive DELETE calls with HTTP 403."""
        try:
            self.box_client.attempt_delete_file(file_id)
            # Should NEVER succeed against a real or compliant mock Fly Box Connector
            return {
                "blocked": False,
                "status_code": 200,
                "message": "WARNING: DELETE was not blocked!",
            }
        except BoxConnectorPolicyDenied as exc:
            self.store.append_audit(
                "connector_policy_enforced",
                {
                    "attempted_action": f"DELETE /2.0/files/{file_id}",
                    "status_code": exc.status_code,
                    "enforced_by": "Fly Sprites Box Connector Gateway",
                },
                file_id=file_id,
            )
            return {
                "blocked": True,
                "status_code": exc.status_code,
                "message": str(exc),
                "policy_rule": "Fly.io Box Sprites Connector forbids deletion, sharing changes, and account administration.",
            }

    def simulate_sprite_sleep_and_wake(self) -> Dict[str, Any]:
        """Simulate a Fly Sprite sleeping and waking by closing and reopening persistent SQLite state."""
        pre_docs = len(self.store.list_documents())
        pre_hash = self.store.get_last_audit_hash()
        self.store.append_audit(
            "sprite_sleep",
            {"docs_indexed": pre_docs, "last_audit_hash": pre_hash},
        )
        self.store.close()

        # Re-open from durable disk (simulating Sprite wake on next HTTP request)
        self.store = SentinelStore(self.config.db_path)
        self.wake_count += 1
        self.store.append_audit(
            "sprite_wake",
            {"wake_count": self.wake_count, "restored_docs": len(self.store.list_documents())},
        )
        chain_ok, chain_len, chain_err = self.store.verify_audit_chain()
        latest_ckpt = self.store.get_latest_checkpoint()
        return {
            "wake_count": self.wake_count,
            "restored_document_count": len(self.store.list_documents()),
            "audit_chain_valid": chain_ok,
            "audit_chain_length": chain_len,
            "audit_chain_error": chain_err,
            "latest_checkpoint": latest_ckpt,
        }

    def get_status(self) -> Dict[str, Any]:
        chain_ok, chain_len, chain_err = self.store.verify_audit_chain()
        docs = self.store.list_documents()
        checkpoints = self.store.list_checkpoints(limit=10)
        discovery = self.box_client.discover_box_connector()
        security_report = run_zero_secret_audit(
            scan_paths=[Path(self.config.workspace_root)]
        )
        return {
            "service": "BoxSprite Sentinel",
            "sprite_name": self.config.sprite_name,
            "boot_time": self.boot_time,
            "wake_count": self.wake_count,
            "connector": {
                "provider": discovery.provider,
                "match": discovery.match,
                "connection_id": discovery.connection_id,
                "gateway_base_url": discovery.gateway_base_url,
                "account_name": discovery.account_name,
                "mode": "local_mock_gateway" if self.config.is_local_mock else "fly_sprites_gateway",
                "requests_sent": self.box_client.request_count,
                "authorization_header_sent": "authorization"
                in {k.lower() for k in self.box_client.last_request_headers},
            },
            "metrics": {
                "documents_indexed": len(docs),
                "injections_blocked": sum(1 for d in docs if d["injection_detected"]),
                "high_or_critical_docs": sum(
                    1 for d in docs if d["severity"] in ("high", "critical")
                ),
                "checkpoints_saved": len(checkpoints),
                "audit_events": chain_len,
            },
            "audit_chain": {
                "valid": chain_ok,
                "length": chain_len,
                "error": chain_err,
                "head_hash": self.store.get_last_audit_hash(),
            },
            "zero_secret_boundary": security_report.to_dict(),
            "latest_checkpoint": checkpoints[0] if checkpoints else None,
        }
