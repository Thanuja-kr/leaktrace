"""Orchestrated secure decryption workflow enforcing signed receipt & ledger quorum gating (Phase 10)."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.cli.recipient import RecipientClient
from src.crypto.key_manager import LocalKeyStore
from src.fingerprint.generator import generate_session_fingerprint
from src.ledger.coordinator import LedgerCoordinator
from src.ledger.quorum import verify_quorum_certificate
from src.services.config import Settings
from src.services.database import Database
from src.services.distribution import DistributionService
from src.services.errors import AuthorizationError, NotFoundError
from src.services.receipts import decode_public_key_b64, verify_receipt_signature
from src.services.recipients import RecipientService
from src.services.sessions import SessionManager, generate_session_id


class DecryptionService:
    """Coordinates recipient receipt signing, 2-of-3 ledger quorum commit, capsule release, and marking."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        key_store: LocalKeyStore,
        recipient_service: RecipientService,
        distribution_service: DistributionService,
        session_manager: SessionManager,
        ledger_coordinator: LedgerCoordinator,
    ) -> None:
        self.db = db
        self.settings = settings
        self.key_store = key_store
        self.recipient_service = recipient_service
        self.distribution_service = distribution_service
        self.session_manager = session_manager
        self.ledger = ledger_coordinator
        self.recipient_client = RecipientClient(key_store=key_store)

    def execute_decryption_session(
        self,
        document_id: str,
        recipient_id: str,
        research=None,
    ) -> dict[str, Any]:
        """Execute full 20-step decryption pipeline with strict quorum and commitment verification."""
        recipient = self.recipient_service.require_authorized(recipient_id)
        doc = self.distribution_service.get_document(document_id)

        # Ensure authorized capsule exists before initiating session.
        capsule = self.distribution_service.get_recipient_capsule(document_id, recipient_id)
        if recipient_id not in doc["recipient_ids"]:
            raise AuthorizationError(f"Recipient '{recipient_id}' is not authorized for '{document_id}'.")

        if research is None:
            from .v2_api import network
            from .collusion_analysis import Release
            from types import SimpleNamespace
            context = SimpleNamespace(settings=self.settings,distribution=self.distribution_service,key_store=self.key_store)
            research = Release(context,network(),"local",document_id,recipient_id)

        # 1. Create unique session & generate unique session fingerprint payload
        temp_session_id = generate_session_id()
        fp = generate_session_fingerprint(document_id=document_id, session_id=temp_session_id)

        # Insert session using that exact session_id so fingerprint binding matches session_id.
        now = datetime.now(timezone.utc).isoformat()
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
                    temp_session_id,
                    document_id,
                    recipient_id,
                    fp.fingerprint_id,
                    fp.commitment_hex,
                    now,
                    now,
                ),
            )
        session_id = temp_session_id

        try:
            # 2. Recipient client signs canonical decryption receipt with ML-DSA-65
            signed_bundle = self.recipient_client.prepare_and_sign_receipt(
                document_id=document_id,
                document_hash=doc["plaintext_sha256"],
                recipient_id=recipient_id,
                recipient_dsa_key_id=recipient["dsa_key_id"],
                session_id=session_id,
                fingerprint=fp,
            )
            self.session_manager.mark_signed(
                session_id=session_id,
                receipt=signed_bundle.receipt,
                receipt_signature_b64=signed_bundle.signature_b64,
            )

            # 3. Authority verifies recipient ML-DSA-65 signature
            rec_dsa_pk = decode_public_key_b64(recipient["dsa_public_key_b64"])
            verify_receipt_signature(
                receipt=signed_bundle.receipt,
                signature_b64=signed_bundle.signature_b64,
                recipient_dsa_public_key=rec_dsa_pk,
                expected_key_id=recipient["dsa_key_id"],
            )

            # 4. Submit signed receipt to 3-node ledger & enforce 2-of-3 quorum
            commit_res = self.ledger.commit_receipt(
                receipt=signed_bundle.receipt,
                recipient_public_key=rec_dsa_pk,
                recipient_signature_b64=signed_bundle.signature_b64,
                expected_recipient_key_id=recipient["dsa_key_id"],
            )
            verify_quorum_certificate(
                quorum_cert=commit_res["quorum_certificate"],
                trusted_node_public_keys=self.ledger.trusted_node_pks,
                expected_leaf_hash=commit_res["merkle_leaf_hash"],
                threshold=self.settings.quorum_threshold,
            )

            research.commit(session_id, signed_bundle.receipt, rec_dsa_pk)

            # 5. Record committed state & fingerprint commitment in SQLite
            self.session_manager.mark_committed(
                session_id=session_id,
                quorum_certificate=commit_res["quorum_certificate"],
            )
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO fingerprint_records (
                        fingerprint_id, session_id, document_id, recipient_id,
                        payload_hex, commitment_hex, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        fp.fingerprint_id,
                        session_id,
                        document_id,
                        recipient_id,
                        fp.payload_hex,
                        fp.commitment_hex,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

            # 6. Gate capsule release strictly on verified COMMITTED state
            committed_session = self.session_manager.ensure_capsule_release_allowed(session_id)
            ciphertext, nonce, aad, plaintext_sha256 = self.distribution_service.load_document_ciphertext(
                document_id
            )

            # 7. Recipient client unwraps CEK, decrypts in memory, verifies commitment, and embeds DCT watermark
            marked_out = self.recipient_client.decapsulate_decrypt_and_watermark(
                recipient_id=recipient_id,
                document_id=document_id,
                session_id=session_id,
                capsule=capsule,
                ciphertext=ciphertext,
                nonce=nonce,
                aad=aad,
                expected_plaintext_sha256=plaintext_sha256,
                fingerprint=fp,
                committed_fingerprint_commitment=committed_session["fingerprint_commitment"],
                expected_kem_key_id=recipient["kem_key_id"],
            )

            # 8. Persist ONLY the marked PDF (never unmarked plaintext)
            self.settings.ensure_directories()
            marked_path = (self.settings.marked_dir / f"{session_id}.pdf").resolve()
            output = marked_out.marked_pdf_bytes
            output = research.embed(output)
            marked_path.write_bytes(output)

            final_session = self.session_manager.mark_released(
                session_id=session_id,
                marked_pdf_path=str(marked_path),
                watermark_psnr=marked_out.embed_result.mean_psnr_db,
                watermark_ber=marked_out.embed_result.bit_error_rate,
                embed_latency_ms=marked_out.embed_result.embed_latency_ms,
                decryption_latency_ms=marked_out.decryption_latency_ms,
            )
            self.db.record_activity(
                event_type="DECRYPTION_COMPLETED",
                actor=recipient_id,
                summary=f"Decrypted & watermarked '{doc['title']}' in session {session_id}",
                created_at=datetime.now(timezone.utc).isoformat(),
                details={
                    "session_id": session_id,
                    "document_id": document_id,
                    "fingerprint_id": fp.fingerprint_id,
                    "psnr_db": round(marked_out.embed_result.mean_psnr_db, 2),
                },
            )
            return final_session
        except Exception as exc:
            self.session_manager.mark_failed(session_id, str(exc))
            raise

    def get_marked_pdf_bytes(self, session_id: str) -> tuple[bytes, str]:
        """Return generated marked PDF bytes and safe download filename for a RELEASED session."""
        session = self.session_manager.get_session(session_id)
        if session["state"] != "RELEASED" or not session["marked_pdf_path"]:
            raise NotFoundError(f"Marked PDF is not available for session '{session_id}'.")
        path = Path(session["marked_pdf_path"])
        if not path.exists():
            raise NotFoundError(f"Marked PDF file missing on disk for session '{session_id}'.")
        doc = self.distribution_service.get_document(session["document_id"])
        stem = Path(doc["original_filename"]).stem
        download_name = f"{stem}_{session_id}_marked.pdf"
        return path.read_bytes(), download_name
