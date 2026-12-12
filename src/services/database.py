"""SQLite3 persistence layer and schema initialization for LeakTrace."""

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS recipients (
    recipient_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    department TEXT NOT NULL,
    kem_public_key_b64 TEXT NOT NULL,
    dsa_public_key_b64 TEXT NOT NULL,
    kem_key_id TEXT NOT NULL UNIQUE,
    dsa_key_id TEXT NOT NULL UNIQUE,
    authorized INTEGER NOT NULL DEFAULT 1,
    is_demo INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    plaintext_sha256 TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    aad_json TEXT NOT NULL,
    ciphertext_path TEXT NOT NULL,
    plaintext_size_bytes INTEGER NOT NULL,
    ciphertext_size_bytes INTEGER NOT NULL,
    page_count INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capsules (
    capsule_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    kem_key_id TEXT NOT NULL,
    kem_ciphertext_b64 TEXT NOT NULL,
    wrap_nonce_b64 TEXT NOT NULL,
    wrapped_cek_b64 TEXT NOT NULL,
    aad_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(document_id, recipient_id),
    FOREIGN KEY(document_id) REFERENCES documents(document_id) ON DELETE CASCADE,
    FOREIGN KEY(recipient_id) REFERENCES recipients(recipient_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS decryption_sessions (
    session_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('CREATED', 'SIGNED', 'COMMITTED', 'RELEASED', 'FAILED')),
    fingerprint_id TEXT,
    fingerprint_commitment TEXT,
    receipt_json TEXT,
    receipt_signature_b64 TEXT,
    quorum_cert_json TEXT,
    watermark_psnr REAL,
    watermark_ber REAL,
    embed_latency_ms REAL,
    decryption_latency_ms REAL,
    marked_pdf_path TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(document_id) REFERENCES documents(document_id) ON DELETE CASCADE,
    FOREIGN KEY(recipient_id) REFERENCES recipients(recipient_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS fingerprint_records (
    fingerprint_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    payload_hex TEXT NOT NULL,
    commitment_hex TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES decryption_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY(document_id) REFERENCES documents(document_id) ON DELETE CASCADE,
    FOREIGN KEY(recipient_id) REFERENCES recipients(recipient_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_investigations (
    investigation_id TEXT PRIMARY KEY,
    analyzed_filename TEXT NOT NULL,
    analyzed_sha256 TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('MATCHED_COPY', 'INCONCLUSIVE', 'INVALID_EVIDENCE')),
    document_id TEXT,
    recipient_id TEXT,
    department TEXT,
    session_id TEXT,
    extraction_status TEXT NOT NULL,
    evidence_status TEXT NOT NULL,
    analysis_latency_ms REAL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_doc_rec ON decryption_sessions(document_id, recipient_id);
CREATE INDEX IF NOT EXISTS idx_fp_commitment ON fingerprint_records(commitment_hex);
CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_logs(created_at DESC);
"""


class Database:
    """Thread-safe per-operation SQLite database wrapper with schema enforcement."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def initialize(self) -> None:
        """Create database directory, apply pragmas, and initialize tables."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a transaction-scoped SQLite connection."""
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def is_healthy(self) -> bool:
        """Return True if SQLite accepts queries and core tables exist."""
        try:
            with self.connect() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM sqlite_master WHERE type='table' AND name='recipients';"
                ).fetchone()
                return bool(row and row["cnt"] == 1)
        except sqlite3.Error:
            return False

    def record_activity(
        self,
        event_type: str,
        actor: str,
        summary: str,
        created_at: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Append an audit activity log item."""
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO activity_logs (event_type, actor, summary, details_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (event_type, actor, summary, json.dumps(details or {}, sort_keys=True), created_at),
            )

    def get_counts(self) -> dict[str, int]:
        """Return current row counts for key domain tables."""
        tables = (
            "recipients",
            "documents",
            "capsules",
            "decryption_sessions",
            "fingerprint_records",
            "forensic_investigations",
            "activity_logs",
        )
        counts: dict[str, int] = {}
        with self.connect() as conn:
            for tbl in tables:
                row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl};").fetchone()
                counts[tbl] = int(row["cnt"]) if row else 0
            auth_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM recipients WHERE authorized = 1;"
            ).fetchone()
            rel_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM decryption_sessions WHERE state = 'RELEASED';"
            ).fetchone()
            counts["authorized_recipients"] = int(auth_row["cnt"]) if auth_row else 0
            counts["completed_sessions"] = int(rel_row["cnt"]) if rel_row else 0
        return counts
