"""Independent SQLite storage for each permissioned LeakTrace ledger node."""

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator


LEDGER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_entries (
    seq_index INTEGER PRIMARY KEY,
    entry_id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL UNIQUE,
    recipient_signature_b64 TEXT NOT NULL,
    prev_entry_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    merkle_leaf_hash TEXT NOT NULL,
    node_signature_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    seq_height INTEGER NOT NULL,
    entry_count INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    latest_entry_hash TEXT NOT NULL,
    checkpoint_json TEXT NOT NULL,
    node_signature_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class LedgerStorage:
    """Per-node SQLite append-only ledger persistence."""

    def __init__(self, db_path: Path, node_id: str) -> None:
        self.db_path = db_path
        self.node_id = node_id
        self.initialize()

    def initialize(self) -> None:
        """Create per-node SQLite schema and default availability state."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(LEDGER_SCHEMA_SQL)
            conn.execute(
                """
                INSERT OR IGNORE INTO node_state (key, value)
                VALUES ('available', '1');
                """
            )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a transaction-scoped SQLite connection."""
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def is_available(self) -> bool:
        """Return whether this logical node is marked online/available."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value FROM node_state WHERE key = 'available';"
            ).fetchone()
        return bool(row and row["value"] == "1")

    def set_available(self, available: bool) -> None:
        """Set logical node availability status."""
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO node_state (key, value) VALUES ('available', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """,
                ("1" if available else "0",),
            )

    def fetch_all_entries(self) -> list[dict[str, Any]]:
        """Fetch all ledger entries ordered by seq_index."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ledger_entries ORDER BY seq_index ASC;"
            ).fetchall()
        return [self._entry_row_to_dict(r) for r in rows]

    def fetch_entry_by_session(self, session_id: str) -> dict[str, Any] | None:
        """Fetch a single entry by session_id."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM ledger_entries WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
        return self._entry_row_to_dict(row) if row else None

    def append_entry(self, entry: dict[str, Any]) -> None:
        """Append a verified entry record at exact next seq_index."""
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    seq_index, entry_id, session_id, document_id, recipient_id,
                    receipt_json, receipt_sha256, recipient_signature_b64,
                    prev_entry_hash, entry_hash, merkle_leaf_hash,
                    node_signature_b64, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    entry["seq_index"],
                    entry["entry_id"],
                    entry["session_id"],
                    entry["document_id"],
                    entry["recipient_id"],
                    entry["receipt_json"],
                    entry["receipt_sha256"],
                    entry["recipient_signature_b64"],
                    entry["prev_entry_hash"],
                    entry["entry_hash"],
                    entry["merkle_leaf_hash"],
                    entry["node_signature_b64"],
                    entry["created_at"],
                ),
            )

    def save_checkpoint(
        self,
        checkpoint_id: str,
        checkpoint: dict[str, Any],
        node_signature_b64: str,
        created_at: str,
    ) -> None:
        """Persist a signed checkpoint snapshot."""
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ledger_checkpoints (
                    checkpoint_id, seq_height, entry_count, merkle_root,
                    latest_entry_hash, checkpoint_json, node_signature_b64, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    checkpoint_id,
                    checkpoint["seq_height"],
                    checkpoint["entry_count"],
                    checkpoint["merkle_root"],
                    checkpoint["latest_entry_hash"],
                    json.dumps(checkpoint, sort_keys=True, separators=(",", ":")),
                    node_signature_b64,
                    created_at,
                ),
            )

    def fetch_latest_checkpoint(self) -> dict[str, Any] | None:
        """Return the latest signed checkpoint stored on this node."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM ledger_checkpoints ORDER BY entry_count DESC, created_at DESC LIMIT 1;"
            ).fetchone()
        if not row:
            return None
        return {
            "checkpoint_id": row["checkpoint_id"],
            "checkpoint": json.loads(row["checkpoint_json"]),
            "node_signature_b64": row["node_signature_b64"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _entry_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "seq_index": int(row["seq_index"]),
            "entry_id": row["entry_id"],
            "session_id": row["session_id"],
            "document_id": row["document_id"],
            "recipient_id": row["recipient_id"],
            "receipt_json": row["receipt_json"],
            "receipt": json.loads(row["receipt_json"]),
            "receipt_sha256": row["receipt_sha256"],
            "recipient_signature_b64": row["recipient_signature_b64"],
            "prev_entry_hash": row["prev_entry_hash"],
            "entry_hash": row["entry_hash"],
            "merkle_leaf_hash": row["merkle_leaf_hash"],
            "node_signature_b64": row["node_signature_b64"],
            "created_at": row["created_at"],
        }
