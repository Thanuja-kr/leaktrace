"""Secure single-ciphertext multi-recipient PDF distribution service (Phase 9)."""

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
from typing import Any

from src.crypto.capsules import KeyCapsule, create_key_capsule
from src.crypto.envelope import encrypt_document, sha256_hex
from src.services.config import PROTOCOL_VERSION, Settings
from src.services.database import Database
from src.services.errors import CryptoError, NotFoundError, ValidationError
from src.services.receipts import decode_public_key_b64
from src.services.recipients import RecipientService
from src.watermark.render import validate_pdf_bytes


def sanitize_filename(raw_name: str) -> str:
    """Prevent path traversal and produce a safe printable PDF filename."""
    base = Path(raw_name or "document.pdf").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        cleaned = "document.pdf"
    if not cleaned.lower().endswith(".pdf"):
        cleaned = f"{cleaned}.pdf"
    return cleaned[:120]


class DistributionService:
    """Authority service that encrypts each synthetic PDF once and builds per-recipient capsules."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        recipient_service: RecipientService,
    ) -> None:
        self.db = db
        self.settings = settings
        self.recipient_service = recipient_service

    def distribute_pdf(
        self,
        pdf_bytes: bytes,
        original_filename: str,
        title: str,
        recipient_ids: list[str],
    ) -> dict[str, Any]:
        """Validate PDF, encrypt once with AES-256-GCM, and issue ML-KEM-768 capsules."""
        clean_title = (title or "").strip()
        if not clean_title or len(clean_title) > 120:
            raise ValidationError("Document title must be between 1 and 120 characters.")

        safe_name = sanitize_filename(original_filename)
        if not safe_name.lower().endswith(".pdf"):
            raise ValidationError("Only PDF files are accepted.")

        unique_recipient_ids = list(dict.fromkeys(r.strip() for r in recipient_ids if r and r.strip()))
        if not unique_recipient_ids:
            raise ValidationError("Select at least one authorized recipient.")

        page_count = validate_pdf_bytes(pdf_bytes, max_bytes=self.settings.max_pdf_bytes)

        # Ensure all selected recipients exist and are currently authorized before encrypting.
        recipients = [self.recipient_service.require_authorized(rid) for rid in unique_recipient_ids]

        document_id = f"doc-{secrets.token_hex(8)}"
        from time import perf_counter
        started = perf_counter()
        envelope, cek = encrypt_document(
            plaintext=pdf_bytes,
            document_id=document_id,
            protocol_version=PROTOCOL_VERSION,
        )

        encryption_ms = (perf_counter()-started)*1000
        self.settings.ensure_directories()
        ciphertext_path = (self.settings.packages_dir / f"{document_id}.enc").resolve()
        # Extra defense against path traversal
        if ciphertext_path.parent != self.settings.packages_dir.resolve():
            raise ValidationError("Invalid package storage path.")
        ciphertext_path.write_bytes(envelope.ciphertext)

        created_at = datetime.now(timezone.utc).isoformat()
        nonce_b64 = base64.b64encode(envelope.nonce).decode("ascii")
        aad_str = envelope.aad.decode("utf-8")

        capsules_summary: list[dict[str, Any]] = []
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    document_id, title, original_filename,
                    plaintext_sha256, ciphertext_sha256, nonce_b64, aad_json,
                    ciphertext_path, plaintext_size_bytes, ciphertext_size_bytes,
                    page_count, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    document_id,
                    clean_title,
                    safe_name,
                    envelope.plaintext_sha256,
                    envelope.ciphertext_sha256,
                    nonce_b64,
                    aad_str,
                    str(ciphertext_path),
                    len(pdf_bytes),
                    len(envelope.ciphertext),
                    page_count,
                    created_at,
                ),
            )

            for rec in recipients:
                kem_pk = decode_public_key_b64(rec["kem_public_key_b64"])
                cap = create_key_capsule(
                    cek=cek,
                    recipient_kem_public_key=kem_pk,
                    recipient_id=rec["recipient_id"],
                    document_id=document_id,
                    kem_key_id=rec["kem_key_id"],
                    protocol_version=PROTOCOL_VERSION,
                )
                capsule_id = f"cap-{secrets.token_hex(8)}"
                conn.execute(
                    """
                    INSERT INTO capsules (
                        capsule_id, document_id, recipient_id,
                        kem_key_id, kem_ciphertext_b64, wrap_nonce_b64,
                        wrapped_cek_b64, aad_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        capsule_id,
                        document_id,
                        rec["recipient_id"],
                        cap.kem_key_id,
                        base64.b64encode(cap.kem_ciphertext).decode("ascii"),
                        base64.b64encode(cap.wrap_nonce).decode("ascii"),
                        base64.b64encode(cap.wrapped_cek).decode("ascii"),
                        cap.aad.decode("utf-8"),
                        created_at,
                    ),
                )
                capsules_summary.append(
                    {
                        "capsule_id": capsule_id,
                        "recipient_id": rec["recipient_id"],
                        "recipient_name": rec["name"],
                        "department": rec["department"],
                        "kem_key_id": cap.kem_key_id,
                        "kem_ciphertext_bytes": len(cap.kem_ciphertext),
                        "wrapped_cek_bytes": len(cap.wrapped_cek),
                    }
                )

        # Clear local CEK reference promptly once capsules are constructed.
        del cek

        self.db.record_activity(
            event_type="DOCUMENT_DISTRIBUTED",
            actor="Authority",
            summary=f"Encrypted and distributed '{clean_title}' ({document_id}) to {len(recipients)} recipient(s)",
            created_at=created_at,
            details={"document_id": document_id, "recipient_ids": unique_recipient_ids},
        )
        doc_record = self.get_document(document_id)
        doc_record["capsules"] = capsules_summary
        doc_record["encryption_ms"] = encryption_ms
        return doc_record

    def list_documents(self) -> list[dict[str, Any]]:
        """List distributed encrypted documents and authorized recipient IDs."""
        with self.db.connect() as conn:
            doc_rows = conn.execute(
                "SELECT * FROM documents ORDER BY created_at DESC;"
            ).fetchall()
            cap_rows = conn.execute(
                """
                SELECT c.document_id, c.capsule_id, c.recipient_id, c.kem_key_id,
                       length(c.kem_ciphertext_b64) AS ct_b64_len, r.name, r.department
                FROM capsules c
                JOIN recipients r ON r.recipient_id = c.recipient_id
                ORDER BY c.created_at ASC;
                """
            ).fetchall()

        caps_by_doc: dict[str, list[dict[str, Any]]] = {}
        for row in cap_rows:
            caps_by_doc.setdefault(row["document_id"], []).append(
                {
                    "capsule_id": row["capsule_id"],
                    "recipient_id": row["recipient_id"],
                    "recipient_name": row["name"],
                    "department": row["department"],
                    "kem_key_id": row["kem_key_id"],
                }
            )

        items: list[dict[str, Any]] = []
        for row in doc_rows:
            doc = self._row_to_public_dict(row)
            doc["capsules"] = caps_by_doc.get(doc["document_id"], [])
            doc["recipient_ids"] = [c["recipient_id"] for c in doc["capsules"]]
            items.append(doc)
        return items

    def get_document(self, document_id: str) -> dict[str, Any]:
        """Fetch one distributed document record (public metadata only)."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM documents WHERE document_id = ?;",
                (document_id,),
            ).fetchone()
            if not row:
                raise NotFoundError(f"Encrypted document '{document_id}' not found.")
            cap_rows = conn.execute(
                """
                SELECT c.capsule_id, c.recipient_id, c.kem_key_id, r.name, r.department
                FROM capsules c
                JOIN recipients r ON r.recipient_id = c.recipient_id
                WHERE c.document_id = ?;
                """,
                (document_id,),
            ).fetchall()
        doc = self._row_to_public_dict(row)
        doc["capsules"] = [
            {
                "capsule_id": r["capsule_id"],
                "recipient_id": r["recipient_id"],
                "recipient_name": r["name"],
                "department": r["department"],
                "kem_key_id": r["kem_key_id"],
            }
            for r in cap_rows
        ]
        doc["recipient_ids"] = [c["recipient_id"] for c in doc["capsules"]]
        return doc

    def get_recipient_capsule(self, document_id: str, recipient_id: str) -> KeyCapsule:
        """Load a recipient's ML-KEM-768 key capsule (only invoked after ledger quorum release)."""
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM capsules
                WHERE document_id = ? AND recipient_id = ?;
                """,
                (document_id, recipient_id),
            ).fetchone()
        if not row:
            raise NotFoundError(
                f"No authorized key capsule exists for recipient '{recipient_id}' on document '{document_id}'."
            )
        try:
            aad_dict = json.loads(row["aad_json"])
            return KeyCapsule(
                document_id=row["document_id"],
                recipient_id=row["recipient_id"],
                kem_key_id=row["kem_key_id"],
                protocol_version=aad_dict["protocol_version"],
                kem_algorithm=aad_dict["kem_algorithm"],
                kem_ciphertext=base64.b64decode(row["kem_ciphertext_b64"].encode("ascii"), validate=True),
                wrap_nonce=base64.b64decode(row["wrap_nonce_b64"].encode("ascii"), validate=True),
                wrapped_cek=base64.b64decode(row["wrapped_cek_b64"].encode("ascii"), validate=True),
                aad=row["aad_json"].encode("utf-8"),
            )
        except Exception as exc:
            raise CryptoError("Stored recipient key capsule is malformed.") from exc

    def load_document_ciphertext(self, document_id: str) -> tuple[bytes, bytes, bytes, str]:
        """Load (ciphertext, nonce, aad, plaintext_sha256) for authorized decryption."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM documents WHERE document_id = ?;",
                (document_id,),
            ).fetchone()
        if not row:
            raise NotFoundError(f"Document '{document_id}' not found.")
        ct_path = Path(row["ciphertext_path"])
        if not ct_path.exists():
            raise NotFoundError(f"Encrypted ciphertext blob missing for '{document_id}'.")
        ct_bytes = ct_path.read_bytes()
        if sha256_hex(ct_bytes) != row["ciphertext_sha256"]:
            raise CryptoError(f"Ciphertext integrity hash mismatch for document '{document_id}'.")
        try:
            aad_bytes = row["aad_json"].encode("utf-8")
            aad_meta = json.loads(row["aad_json"])
            if aad_meta.get("document_id") != document_id:
                raise CryptoError("Document AAD document_id mismatch.")
            nonce = base64.b64decode(row["nonce_b64"].encode("ascii"), validate=True)
        except CryptoError:
            raise
        except Exception as exc:
            raise CryptoError("Stored encrypted envelope metadata is malformed.") from exc
        return (
            ct_bytes,
            nonce,
            aad_bytes,
            row["plaintext_sha256"],
        )

    @staticmethod
    def _row_to_public_dict(row: Any) -> dict[str, Any]:
        return {
            "document_id": row["document_id"],
            "title": row["title"],
            "original_filename": row["original_filename"],
            "plaintext_sha256": row["plaintext_sha256"],
            "ciphertext_sha256": row["ciphertext_sha256"],
            "plaintext_size_bytes": int(row["plaintext_size_bytes"]),
            "ciphertext_size_bytes": int(row["ciphertext_size_bytes"]),
            "page_count": int(row["page_count"]),
            "created_at": row["created_at"],
        }
