"""Recipient registration, authorization, and revocation service (Phase 4)."""

import base64
from datetime import datetime, timezone
import re
import secrets
from typing import Any

from src.crypto.key_manager import LocalKeyStore
from src.services.database import Database
from src.services.errors import AuthorizationError, NotFoundError, ValidationError

DEMO_RECIPIENTS: tuple[tuple[str, str, str], ...] = (
    ("recipient-a", "Recipient A", "Operations Department"),
    ("recipient-b", "Recipient B", "Research Department"),
    ("recipient-c", "Recipient C", "Administration Department"),
)


def utc_now_iso() -> str:
    """Return current UTC ISO-8601 timestamp."""
    return datetime.now(timezone.utc).isoformat()


def _sanitize_recipient_id(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    slug = slug[:24] or "recipient"
    return f"{slug}-{secrets.token_hex(4)}"


class RecipientService:
    """Manages recipient identities, public key registrations, and future authorization.

    NOTE: Demonstration recipient selection operates as a local identity simulation
    for offline MVP evaluation and does not replace enterprise IAM/MFA authentication.
    """

    def __init__(self, db: Database, key_store: LocalKeyStore) -> None:
        self.db = db
        self.key_store = key_store

    def register_recipient(
        self,
        name: str,
        department: str,
        recipient_id: str | None = None,
        is_demo: bool = False,
    ) -> dict[str, Any]:
        """Register a recipient with fresh runtime ML-KEM-768 and ML-DSA-65 key pairs."""
        clean_name = name.strip()
        clean_dept = department.strip()
        if not clean_name or len(clean_name) > 80:
            raise ValidationError("Recipient name must be between 1 and 80 characters.")
        if not clean_dept or len(clean_dept) > 80:
            raise ValidationError("Recipient department must be between 1 and 80 characters.")

        rid = recipient_id.strip() if recipient_id else _sanitize_recipient_id(clean_name)
        if not re.fullmatch(r"[a-zA-Z0-9_-]{3,64}", rid):
            raise ValidationError("Recipient ID must match [a-zA-Z0-9_-]{3,64}.")

        with self.db.connect() as conn:
            existing = conn.execute(
                "SELECT recipient_id FROM recipients WHERE recipient_id = ?;",
                (rid,),
            ).fetchone()
            if existing:
                raise ValidationError(f"Recipient '{rid}' already exists.")

        kem_kp, dsa_kp = self.key_store.provision_recipient_keys(rid)
        created_at = utc_now_iso()
        kem_pk_b64 = base64.b64encode(kem_kp.public_key).decode("ascii")
        dsa_pk_b64 = base64.b64encode(dsa_kp.public_key).decode("ascii")

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO recipients (
                    recipient_id, name, department,
                    kem_public_key_b64, dsa_public_key_b64,
                    kem_key_id, dsa_key_id,
                    authorized, is_demo, revoked_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, NULL, ?);
                """,
                (
                    rid,
                    clean_name,
                    clean_dept,
                    kem_pk_b64,
                    dsa_pk_b64,
                    kem_kp.key_id,
                    dsa_kp.key_id,
                    1 if is_demo else 0,
                    created_at,
                ),
            )

        self.db.record_activity(
            event_type="RECIPIENT_REGISTERED",
            actor="Authority",
            summary=f"Registered recipient {clean_name} ({clean_dept})",
            created_at=created_at,
            details={"recipient_id": rid, "kem_key_id": kem_kp.key_id, "dsa_key_id": dsa_kp.key_id},
        )
        return self.get_recipient(rid)

    def ensure_demo_recipients(self) -> list[dict[str, Any]]:
        """Idempotently provision the three standard demonstration recipients."""
        result: list[dict[str, Any]] = []
        for rid, name, dept in DEMO_RECIPIENTS:
            with self.db.connect() as conn:
                row = conn.execute(
                    "SELECT recipient_id FROM recipients WHERE recipient_id = ?;",
                    (rid,),
                ).fetchone()
            if row:
                result.append(self.get_recipient(rid))
            else:
                result.append(
                    self.register_recipient(
                        name=name,
                        department=dept,
                        recipient_id=rid,
                        is_demo=True,
                    )
                )
        return result

    def list_recipients(self) -> list[dict[str, Any]]:
        """List all registered recipients (public metadata only; never private keys)."""
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT recipient_id, name, department,
                       kem_public_key_b64, dsa_public_key_b64,
                       kem_key_id, dsa_key_id,
                       authorized, is_demo, revoked_at, created_at
                FROM recipients
                ORDER BY created_at ASC, recipient_id ASC;
                """
            ).fetchall()
        return [self._row_to_public_dict(row) for row in rows]

    def get_recipient(self, recipient_id: str) -> dict[str, Any]:
        """Return public registration metadata for one recipient."""
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT recipient_id, name, department,
                       kem_public_key_b64, dsa_public_key_b64,
                       kem_key_id, dsa_key_id,
                       authorized, is_demo, revoked_at, created_at
                FROM recipients
                WHERE recipient_id = ?;
                """,
                (recipient_id,),
            ).fetchone()
        if not row:
            raise NotFoundError(f"Recipient '{recipient_id}' not found.")
        return self._row_to_public_dict(row)

    def require_authorized(self, recipient_id: str) -> dict[str, Any]:
        """Return recipient record or raise AuthorizationError if revoked."""
        rec = self.get_recipient(recipient_id)
        if not rec["authorized"]:
            raise AuthorizationError(
                f"Recipient '{recipient_id}' is revoked and not authorized for distribution or decryption."
            )
        return rec

    def revoke_recipient(self, recipient_id: str) -> dict[str, Any]:
        """Revoke future document distribution and decryption authorization."""
        self.get_recipient(recipient_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE recipients
                SET authorized = 0, revoked_at = ?
                WHERE recipient_id = ?;
                """,
                (now, recipient_id),
            )
        self.db.record_activity(
            event_type="RECIPIENT_REVOKED",
            actor="Authority",
            summary=f"Revoked future authorization for {recipient_id}",
            created_at=now,
            details={"recipient_id": recipient_id},
        )
        return self.get_recipient(recipient_id)

    def authorize_recipient(self, recipient_id: str) -> dict[str, Any]:
        """Restore authorization for a previously revoked recipient."""
        self.get_recipient(recipient_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE recipients
                SET authorized = 1, revoked_at = NULL
                WHERE recipient_id = ?;
                """,
                (recipient_id,),
            )
        self.db.record_activity(
            event_type="RECIPIENT_AUTHORIZED",
            actor="Authority",
            summary=f"Authorized recipient {recipient_id}",
            created_at=now,
            details={"recipient_id": recipient_id},
        )
        return self.get_recipient(recipient_id)

    @staticmethod
    def _row_to_public_dict(row: Any) -> dict[str, Any]:
        return {
            "recipient_id": row["recipient_id"],
            "name": row["name"],
            "department": row["department"],
            "kem_key_id": row["kem_key_id"],
            "dsa_key_id": row["dsa_key_id"],
            "kem_public_key_b64": row["kem_public_key_b64"],
            "dsa_public_key_b64": row["dsa_public_key_b64"],
            "authorized": bool(row["authorized"]),
            "is_demo": bool(row["is_demo"]),
            "revoked_at": row["revoked_at"],
            "created_at": row["created_at"],
            "identity_mode": "local_simulation",
        }
