from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


GENESIS_HASH = "0" * 64


class SentinelStore:
    """Persistent SQLite knowledge index + SHA-256 hash-chained audit trail + checkpoints.

    Designed for Fly.io Sprites: the database lives on the Sprite's durable
    disk so indexed documents, hash-chained audit events, and checkpoints
    survive automatic sleep/wake cycles and process restarts.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS documents (
                file_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                etag TEXT,
                sha1 TEXT,
                doc_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                injection_detected INTEGER NOT NULL DEFAULT 0,
                triage_json TEXT NOT NULL,
                box_comment_id TEXT,
                box_task_id TEXT,
                digest_file_id TEXT,
                processed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                file_id TEXT,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                sprite_name TEXT NOT NULL,
                docs_processed INTEGER NOT NULL,
                injections_blocked INTEGER NOT NULL,
                last_audit_hash TEXT NOT NULL,
                digest_file_id TEXT,
                note TEXT NOT NULL,
                state_json TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    @staticmethod
    def _compute_entry_hash(
        timestamp: str,
        event_type: str,
        actor: str,
        file_id: Optional[str],
        details_json: str,
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "timestamp": timestamp,
                "event_type": event_type,
                "actor": actor,
                "file_id": file_id,
                "details_json": details_json,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get_last_audit_hash(self) -> str:
        row = self._conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return str(row["entry_hash"]) if row else GENESIS_HASH

    def append_audit(
        self,
        event_type: str,
        details: Dict[str, Any],
        *,
        actor: str = "boxsprite-sentinel",
        file_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        details_json = json.dumps(details, sort_keys=True)
        prev_hash = self.get_last_audit_hash()
        entry_hash = self._compute_entry_hash(
            ts, event_type, actor, file_id, details_json, prev_hash
        )
        cur = self._conn.execute(
            """
            INSERT INTO audit_log (timestamp, event_type, actor, file_id, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, actor, file_id, details_json, prev_hash, entry_hash),
        )
        self._conn.commit()
        return {
            "id": cur.lastrowid,
            "timestamp": ts,
            "event_type": event_type,
            "actor": actor,
            "file_id": file_id,
            "details": details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_audit_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for row in rows:
            out.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "actor": row["actor"],
                    "file_id": row["file_id"],
                    "details": json.loads(row["details_json"]),
                    "prev_hash": row["prev_hash"],
                    "entry_hash": row["entry_hash"],
                }
            )
        return out

    def verify_audit_chain(self) -> Tuple[bool, int, Optional[str]]:
        """Verify integrity of the entire SHA-256 hash-chained audit trail."""
        rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return (
                    False,
                    len(rows),
                    f"Broken prev_hash link at audit entry #{row['id']}",
                )
            recomputed = self._compute_entry_hash(
                row["timestamp"],
                row["event_type"],
                row["actor"],
                row["file_id"],
                row["details_json"],
                row["prev_hash"],
            )
            if recomputed != row["entry_hash"]:
                return (
                    False,
                    len(rows),
                    f"Hash mismatch (tampering detected) at audit entry #{row['id']}",
                )
            expected_prev = row["entry_hash"]
        return True, len(rows), None

    def upsert_document(
        self,
        *,
        file_id: str,
        name: str,
        etag: Optional[str],
        sha1: Optional[str],
        doc_type: str,
        severity: str,
        injection_detected: bool,
        triage_dict: Dict[str, Any],
        box_comment_id: Optional[str] = None,
        box_task_id: Optional[str] = None,
        digest_file_id: Optional[str] = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            """
            INSERT INTO documents (
                file_id, name, etag, sha1, doc_type, severity, injection_detected,
                triage_json, box_comment_id, box_task_id, digest_file_id, processed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_id) DO UPDATE SET
                name=excluded.name,
                etag=excluded.etag,
                sha1=excluded.sha1,
                doc_type=excluded.doc_type,
                severity=excluded.severity,
                injection_detected=excluded.injection_detected,
                triage_json=excluded.triage_json,
                box_comment_id=COALESCE(excluded.box_comment_id, documents.box_comment_id),
                box_task_id=COALESCE(excluded.box_task_id, documents.box_task_id),
                digest_file_id=COALESCE(excluded.digest_file_id, documents.digest_file_id),
                processed_at=excluded.processed_at
            """,
            (
                str(file_id),
                name,
                etag,
                sha1,
                doc_type,
                severity,
                1 if injection_detected else 0,
                json.dumps(triage_dict, sort_keys=True),
                box_comment_id,
                box_task_id,
                digest_file_id,
                now,
            ),
        )
        self._conn.commit()

    def get_document(self, file_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM documents WHERE file_id = ?", (str(file_id),)
        ).fetchone()
        if not row:
            return None
        return self._row_to_doc(row)

    def list_documents(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM documents ORDER BY processed_at DESC, file_id ASC"
        ).fetchall()
        return [self._row_to_doc(r) for r in rows]

    @staticmethod
    def _row_to_doc(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "file_id": row["file_id"],
            "name": row["name"],
            "etag": row["etag"],
            "sha1": row["sha1"],
            "doc_type": row["doc_type"],
            "severity": row["severity"],
            "injection_detected": bool(row["injection_detected"]),
            "triage": json.loads(row["triage_json"]),
            "box_comment_id": row["box_comment_id"],
            "box_task_id": row["box_task_id"],
            "digest_file_id": row["digest_file_id"],
            "processed_at": row["processed_at"],
        }

    def create_checkpoint(
        self,
        sprite_name: str,
        note: str,
        digest_file_id: Optional[str] = None,
        extra_state: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        checkpoint_id = f"ckpt_{uuid.uuid4().hex[:10]}"
        created_at = datetime.now(timezone.utc).isoformat()
        docs = self.list_documents()
        injections_blocked = sum(1 for d in docs if d["injection_detected"])
        last_hash = self.get_last_audit_hash()
        state = {
            "indexed_file_ids": [d["file_id"] for d in docs],
            "extra": extra_state or {},
        }
        self._conn.execute(
            """
            INSERT INTO checkpoints (
                checkpoint_id, created_at, sprite_name, docs_processed,
                injections_blocked, last_audit_hash, digest_file_id, note, state_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint_id,
                created_at,
                sprite_name,
                len(docs),
                injections_blocked,
                last_hash,
                digest_file_id,
                note,
                json.dumps(state, sort_keys=True),
            ),
        )
        self._conn.commit()
        return {
            "checkpoint_id": checkpoint_id,
            "created_at": created_at,
            "sprite_name": sprite_name,
            "docs_processed": len(docs),
            "injections_blocked": injections_blocked,
            "last_audit_hash": last_hash,
            "digest_file_id": digest_file_id,
            "note": note,
            "state": state,
        }

    def list_checkpoints(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM checkpoints ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            {
                "checkpoint_id": r["checkpoint_id"],
                "created_at": r["created_at"],
                "sprite_name": r["sprite_name"],
                "docs_processed": r["docs_processed"],
                "injections_blocked": r["injections_blocked"],
                "last_audit_hash": r["last_audit_hash"],
                "digest_file_id": r["digest_file_id"],
                "note": r["note"],
                "state": json.loads(r["state_json"]),
            }
            for r in rows
        ]

    def get_latest_checkpoint(self) -> Optional[Dict[str, Any]]:
        ckpts = self.list_checkpoints(limit=1)
        return ckpts[0] if ckpts else None
