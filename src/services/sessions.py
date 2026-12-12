"""Decryption session state machine and replay prevention (Phase 5).

Security limitation note (MVP):
Software-only gating ensures a valid committed receipt is recorded prior to key
capsule release, but once a content key or decrypted document is released to a
recipient endpoint, a compromised recipient could retain that key outside
LeakTrace's software boundary.
"""

from datetime import datetime, timezone
import json
import secrets
from typing import Any

from src.services.database import Database
from src.services.errors import NotFoundError, ReplayError

SESSION_STATES = ("CREATED", "SIGNED", "COMMITTED", "RELEASED", "FAILED")

VALID_TRANSITIONS: dict[str, set[str]] = {
    "CREATED": {"SIGNED", "FAILED"},
    "SIGNED": {"COMMITTED", "FAILED"},
    "COMMITTED": {"RELEASED", "FAILED"},
    "RELEASED": set(),
    "FAILED": set(),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_session_id() -> str:
    """Generate a cryptographically random unique session identifier."""
    return f"sess-{secrets.token_hex(12)}"


class SessionManager:
    """Tracks decryption session lifecycle, enforcing state transitions and replay protection."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create_session(
        self,
        document_id: str,
        recipient_id: str,
        fingerprint_id: str,
        fingerprint_commitment: str,
    ) -> dict[str, Any]:
        """Create a new decryption session in CREATED state."""
        session_id = generate_session_id()
        now = _now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO decryption_sessions (
                    session_id, document_id, recipient_id, state,
                    fingerprint_id, fingerprint_commitment,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, 'CREATED', ?, ?, ?, ?);
                """,
                (
                    session_id,
                    document_id,
                    recipient_id,
                    fingerprint_id,
                    fingerprint_commitment,
                    now,
                    now,
                ),
            )
        return self.get_session(session_id)

    def mark_signed(
        self,
        session_id: str,
        receipt: dict[str, Any],
        receipt_signature_b64: str,
    ) -> dict[str, Any]:
        """Transition CREATED -> SIGNED after verifying signature is attached."""
        session = self.get_session(session_id)
        self._assert_transition(session["state"], "SIGNED", session_id)
        now = _now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE decryption_sessions
                SET state = 'SIGNED',
                    receipt_json = ?,
                    receipt_signature_b64 = ?,
                    updated_at = ?
                WHERE session_id = ? AND state = 'CREATED';
                """,
                (
                    json.dumps(receipt, sort_keys=True, separators=(",", ":")),
                    receipt_signature_b64,
                    now,
                    session_id,
                ),
            )
        return self.get_session(session_id)

    def mark_committed(
        self,
        session_id: str,
        quorum_certificate: dict[str, Any],
    ) -> dict[str, Any]:
        """Transition SIGNED -> COMMITTED once 2-of-3 ledger quorum is verified."""
        session = self.get_session(session_id)
        self._assert_transition(session["state"], "COMMITTED", session_id)
        now = _now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE decryption_sessions
                SET state = 'COMMITTED',
                    quorum_cert_json = ?,
                    updated_at = ?
                WHERE session_id = ? AND state = 'SIGNED';
                """,
                (json.dumps(quorum_certificate, sort_keys=True), now, session_id),
            )
        return self.get_session(session_id)

    def mark_released(
        self,
        session_id: str,
        marked_pdf_path: str,
        watermark_psnr: float,
        watermark_ber: float,
        embed_latency_ms: float,
        decryption_latency_ms: float,
    ) -> dict[str, Any]:
        """Transition COMMITTED -> RELEASED after watermark embedding completes."""
        session = self.get_session(session_id)
        self._assert_transition(session["state"], "RELEASED", session_id)
        now = _now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE decryption_sessions
                SET state = 'RELEASED',
                    marked_pdf_path = ?,
                    watermark_psnr = ?,
                    watermark_ber = ?,
                    embed_latency_ms = ?,
                    decryption_latency_ms = ?,
                    updated_at = ?
                WHERE session_id = ? AND state = 'COMMITTED';
                """,
                (
                    marked_pdf_path,
                    watermark_psnr,
                    watermark_ber,
                    embed_latency_ms,
                    decryption_latency_ms,
                    now,
                    session_id,
                ),
            )
        return self.get_session(session_id)

    def mark_failed(self, session_id: str, error_message: str) -> dict[str, Any]:
        """Transition non-terminal session to FAILED."""
        session = self.get_session(session_id)
        if session["state"] in ("RELEASED", "FAILED"):
            return session
        now = _now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE decryption_sessions
                SET state = 'FAILED', error_message = ?, updated_at = ?
                WHERE session_id = ?;
                """,
                (error_message, now, session_id),
            )
        return self.get_session(session_id)

    def ensure_capsule_release_allowed(self, session_id: str) -> dict[str, Any]:
        """Enforce that capsule release only occurs once for a valid COMMITTED session."""
        session = self.get_session(session_id)
        if session["state"] == "RELEASED":
            raise ReplayError(f"Session '{session_id}' has already released its output; replay rejected.")
        if session["state"] != "COMMITTED" or not session["quorum_cert"]:
            raise ReplayError(
                f"Session '{session_id}' is in state '{session['state']}' and lacks verified ledger commitment."
            )
        return session

    def get_session(self, session_id: str) -> dict[str, Any]:
        """Fetch session record."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM decryption_sessions WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
        if not row:
            raise NotFoundError(f"Decryption session '{session_id}' not found.")
        return self._row_to_dict(row)

    def list_sessions(self) -> list[dict[str, Any]]:
        """List decryption sessions newest-first."""
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM decryption_sessions ORDER BY created_at DESC;"
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    @staticmethod
    def _assert_transition(current: str, target: str, session_id: str) -> None:
        if target not in VALID_TRANSITIONS.get(current, set()):
            raise ReplayError(
                f"Invalid state transition {current} -> {target} for session '{session_id}'."
            )

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "session_id": row["session_id"],
            "document_id": row["document_id"],
            "recipient_id": row["recipient_id"],
            "state": row["state"],
            "fingerprint_id": row["fingerprint_id"],
            "fingerprint_commitment": row["fingerprint_commitment"],
            "receipt": json.loads(row["receipt_json"]) if row["receipt_json"] else None,
            "receipt_signature_b64": row["receipt_signature_b64"],
            "quorum_cert": json.loads(row["quorum_cert_json"]) if row["quorum_cert_json"] else None,
            "watermark_psnr": row["watermark_psnr"],
            "watermark_ber": row["watermark_ber"],
            "embed_latency_ms": row["embed_latency_ms"],
            "decryption_latency_ms": row["decryption_latency_ms"],
            "marked_pdf_path": row["marked_pdf_path"],
            "error_message": row["error_message"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
