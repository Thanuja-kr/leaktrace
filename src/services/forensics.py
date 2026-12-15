"""Forensic leak analysis and multi-layer cryptographic attribution service (Phase 11)."""

import base64
from datetime import datetime, timezone
import json
import secrets
import time
from typing import Any

from src.crypto.envelope import sha256_hex
from src.crypto.key_manager import LocalKeyStore
from src.fingerprint.decoder import verify_fingerprint_binding
from src.ledger.coordinator import LedgerCoordinator
from src.ledger.merkle import hash_leaf, verify_merkle_proof
from src.ledger.node import compute_entry_hash
from src.ledger.quorum import verify_quorum_certificate
from src.services.config import PROTOCOL_VERSION, Settings
from src.services.database import Database
from src.services.errors import CryptoError, LedgerTamperError, NotFoundError, QuorumError, WatermarkError
from src.services.receipts import receipt_digest_hex, verify_receipt_signature
from src.watermark.pdf_pipeline import extract_watermark_from_pdf
from src.watermark.render import validate_pdf_bytes

ATTRIBUTION_NOTICE = (
    "Forensic attribution associates the analyzed PDF artifact with a recorded "
    "document copy and decryption session. It is NOT standalone proof of personal guilt."
)


class ForensicAnalyzerService:
    """Extracts blind watermarks from suspected leaked PDFs and validates ledger/PQC proofs."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        key_store: LocalKeyStore,
        ledger_coordinator: LedgerCoordinator,
    ) -> None:
        self.db = db
        self.settings = settings
        self.key_store = key_store
        self.ledger = ledger_coordinator

    def analyze_pdf(self, pdf_bytes: bytes, filename: str) -> dict[str, Any]:
        """Run blind extraction, fingerprint commitment validation, and 3-node ledger proof checks."""
        t0 = time.perf_counter()
        validate_pdf_bytes(pdf_bytes, max_bytes=self.settings.max_pdf_bytes)
        analyzed_sha256 = sha256_hex(pdf_bytes)
        investigation_id = f"inv-{secrets.token_hex(8)}"
        created_at = datetime.now(timezone.utc).isoformat()

        # 1. Attempt blind DCT watermark extraction
        try:
            extract_res = extract_watermark_from_pdf(pdf_bytes)
            decoded = extract_res.decoded
            extraction_status = "EXTRACTED"
            ecc_corrected = extract_res.ecc_errors_corrected
        except WatermarkError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return self._save_and_return(
                investigation_id=investigation_id,
                filename=filename,
                analyzed_sha256=analyzed_sha256,
                outcome="INCONCLUSIVE",
                document_id=None,
                recipient_id=None,
                department=None,
                session_id=None,
                receipt_timestamp=None,
                extraction_status="FAILED",
                fingerprint_commitment_status="NOT_AVAILABLE",
                recipient_signature_status="NOT_CHECKED",
                merkle_proof_status="NOT_CHECKED",
                ledger_quorum_status="NOT_CHECKED",
                evidence_verification_status="INCONCLUSIVE",
                analysis_latency_ms=elapsed_ms,
                evidence_package={
                    "investigation_id": investigation_id,
                    "protocol_version": PROTOCOL_VERSION,
                    "analyzed_filename": filename,
                    "analyzed_file_sha256": analyzed_sha256,
                    "outcome": "INCONCLUSIVE",
                    "reason": exc.message,
                    "attribution_notice": ATTRIBUTION_NOTICE,
                    "created_at": created_at,
                },
                created_at=created_at,
            )

        # 2. Look up recovered fingerprint_id in committed fingerprint_records + session
        with self.db.connect() as conn:
            fp_row = conn.execute(
                "SELECT * FROM fingerprint_records WHERE fingerprint_id = ?;",
                (decoded.fingerprint_id,),
            ).fetchone()

        if fp_row is None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return self._save_and_return(
                investigation_id=investigation_id,
                filename=filename,
                analyzed_sha256=analyzed_sha256,
                outcome="INVALID_EVIDENCE",
                document_id=None,
                recipient_id=None,
                department=None,
                session_id=None,
                receipt_timestamp=None,
                extraction_status=extraction_status,
                fingerprint_commitment_status="UNKNOWN_FINGERPRINT",
                recipient_signature_status="NOT_FOUND",
                merkle_proof_status="NOT_FOUND",
                ledger_quorum_status="NOT_FOUND",
                evidence_verification_status="INVALID_EVIDENCE",
                analysis_latency_ms=elapsed_ms,
                evidence_package={
                    "investigation_id": investigation_id,
                    "protocol_version": PROTOCOL_VERSION,
                    "analyzed_filename": filename,
                    "analyzed_file_sha256": analyzed_sha256,
                    "recovered_fingerprint": {
                        "fingerprint_id": decoded.fingerprint_id,
                        "payload_hex": decoded.payload_hex,
                        "ecc_errors_corrected": ecc_corrected,
                    },
                    "outcome": "INVALID_EVIDENCE",
                    "reason": "Recovered fingerprint does not match any committed ledger session.",
                    "attribution_notice": ATTRIBUTION_NOTICE,
                    "created_at": created_at,
                },
                created_at=created_at,
            )

        session_id = fp_row["session_id"]
        document_id = fp_row["document_id"]
        recipient_id = fp_row["recipient_id"]

        with self.db.connect() as conn:
            sess_row = conn.execute(
                "SELECT * FROM decryption_sessions WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
            rec_row = conn.execute(
                "SELECT * FROM recipients WHERE recipient_id = ?;",
                (recipient_id,),
            ).fetchone()

        department = rec_row["department"] if rec_row else None
        receipt = json.loads(sess_row["receipt_json"]) if sess_row and sess_row["receipt_json"] else {}
        receipt_sig = sess_row["receipt_signature_b64"] if sess_row else ""
        quorum_cert = json.loads(sess_row["quorum_cert_json"]) if sess_row and sess_row["quorum_cert_json"] else {}
        receipt_ts = receipt.get("timestamp_utc")

        # 3. Verify fingerprint commitment binding & DB payload consistency
        commitment_ok = bool(
            receipt
            and decoded.payload_hex == fp_row["payload_hex"]
            and verify_fingerprint_binding(
                decoded=decoded,
                document_id=document_id,
                session_id=session_id,
                expected_commitment=receipt.get("fingerprint_commitment", ""),
            )
        )
        fp_commit_status = "VALID" if commitment_ok else "INVALID"

        # 4. Verify recipient ML-DSA-65 signature using independently trusted public key registry
        trusted_registry = self.key_store.load_trusted_public_registry()
        trusted_rec = trusted_registry["recipients"].get(recipient_id)
        rec_sig_status = "INVALID"
        if trusted_rec and receipt and receipt_sig:
            try:
                rec_pk = base64.b64decode(trusted_rec["dsa_public_key_b64"].encode("ascii"))
                verify_receipt_signature(
                    receipt=receipt,
                    signature_b64=receipt_sig,
                    recipient_dsa_public_key=rec_pk,
                    expected_key_id=trusted_rec["dsa_key_id"],
                )
                rec_sig_status = "VALID"
            except CryptoError:
                rec_sig_status = "INVALID"

        # 5. Verify Merkle inclusion proof & 2-of-3 ledger quorum against trusted node keys
        trusted_node_pks = {
            nid: base64.b64decode(meta["public_key_b64"].encode("ascii"))
            for nid, meta in trusted_registry["ledger_nodes"].items()
        }
        merkle_status = "INVALID"
        quorum_status = "INVALID"
        entry_hash = ""
        merkle_leaf_hash = ""
        seq_index: int | None = None
        prev_entry_hash = ""

        try:
            ledger_proof_bundle = self.ledger.get_session_proof(session_id)
            entry_rec = ledger_proof_bundle["entry"]
            seq_index = int(entry_rec["seq_index"])
            prev_entry_hash = entry_rec["prev_entry_hash"]
            entry_hash = entry_rec["entry_hash"]
            merkle_leaf_hash = entry_rec["merkle_leaf_hash"]

            # Ensure ledger entry matches receipt digest, signature, and entry/leaf hashes
            expected_receipt_hash = receipt_digest_hex(receipt)
            if (
                entry_rec["receipt_sha256"] != expected_receipt_hash
                or entry_rec["recipient_signature_b64"] != receipt_sig
            ):
                raise LedgerTamperError("Ledger entry receipt or signature mismatch.")

            recomputed_entry_hash = compute_entry_hash(
                seq_index=seq_index,
                prev_entry_hash=prev_entry_hash,
                receipt_sha256=expected_receipt_hash,
                recipient_signature_b64=receipt_sig,
            )
            recomputed_leaf_hash = hash_leaf(recomputed_entry_hash)
            if recomputed_entry_hash != entry_hash or recomputed_leaf_hash != merkle_leaf_hash:
                raise LedgerTamperError("Ledger entry hash or leaf hash recomputation mismatch.")

            # Verify live ledger inclusion proof against live ledger node root (supports multi-session growth)
            live_merkle_proof = ledger_proof_bundle["merkle_proof"]
            live_checkpoint = ledger_proof_bundle.get("checkpoint", {})
            if live_merkle_proof.get("leaf_index") != seq_index:
                raise LedgerTamperError("Live Merkle proof leaf index mismatch.")
            verify_merkle_proof(
                leaf_hash=merkle_leaf_hash,
                proof=live_merkle_proof,
                expected_root=live_checkpoint.get("merkle_root"),
            )
            merkle_status = "VALID"

            # Verify historical 2-of-3 quorum certificate (signed checkpoint + commit-time Merkle proof)
            verify_quorum_certificate(
                quorum_cert=quorum_cert,
                trusted_node_public_keys=trusted_node_pks,
                expected_leaf_hash=merkle_leaf_hash,
                threshold=self.settings.quorum_threshold,
            )
            quorum_status = "VALID"
        except (NotFoundError, LedgerTamperError, QuorumError, CryptoError, KeyError, TypeError, ValueError):
            pass

        all_valid = (
            commitment_ok
            and rec_sig_status == "VALID"
            and merkle_status == "VALID"
            and quorum_status == "VALID"
        )
        outcome = "MATCHED_COPY" if all_valid else "INVALID_EVIDENCE"
        evidence_status = "VERIFIED" if all_valid else "INVALID_EVIDENCE"
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        evidence_package = {
            "evidence_version": "1.0",
            "investigation_id": investigation_id,
            "protocol_version": PROTOCOL_VERSION,
            "outcome": outcome,
            "attribution_notice": ATTRIBUTION_NOTICE,
            "analyzed_filename": filename,
            "analyzed_file_sha256": analyzed_sha256,
            "recovered_fingerprint": {
                "fingerprint_id": decoded.fingerprint_id,
                "version": decoded.version,
                "payload_hex": decoded.payload_hex,
                "binding_tag_hex": decoded.binding_tag_hex,
                "commitment_hex": fp_row["commitment_hex"],
                "ecc_errors_corrected": ecc_corrected,
            },
            "signed_receipt": receipt,
            "recipient_signature_b64": receipt_sig,
            "recipient_key_id": receipt.get("recipient_public_key_id"),
            "associated_recipient": {
                "recipient_id": recipient_id,
                "name": rec_row["name"] if rec_row else recipient_id,
                "department": department,
            },
            "ledger_evidence": {
                "seq_index": seq_index,
                "prev_entry_hash": prev_entry_hash,
                "entry_hash": entry_hash,
                "merkle_leaf_hash": merkle_leaf_hash,
                "merkle_inclusion_proof": quorum_cert.get("merkle_proof"),
                "signed_checkpoint": quorum_cert.get("checkpoint"),
                "checkpoint_hash": quorum_cert.get("checkpoint_hash"),
                "quorum_certificate": quorum_cert,
            },
            "verification_summary": {
                "extraction_status": extraction_status,
                "fingerprint_commitment_status": fp_commit_status,
                "recipient_signature_status": rec_sig_status,
                "merkle_proof_status": merkle_status,
                "ledger_quorum_status": quorum_status,
                "evidence_verification_status": evidence_status,
                "analysis_latency_ms": round(elapsed_ms, 2),
                "verified_at_utc": created_at,
            },
        }

        return self._save_and_return(
            investigation_id=investigation_id,
            filename=filename,
            analyzed_sha256=analyzed_sha256,
            outcome=outcome,
            document_id=document_id,
            recipient_id=recipient_id,
            department=department,
            session_id=session_id,
            receipt_timestamp=receipt_ts,
            extraction_status=extraction_status,
            fingerprint_commitment_status=fp_commit_status,
            recipient_signature_status=rec_sig_status,
            merkle_proof_status=merkle_status,
            ledger_quorum_status=quorum_status,
            evidence_verification_status=evidence_status,
            analysis_latency_ms=elapsed_ms,
            evidence_package=evidence_package,
            created_at=created_at,
        )

    def _save_and_return(
        self,
        *,
        investigation_id: str,
        filename: str,
        analyzed_sha256: str,
        outcome: str,
        document_id: str | None,
        recipient_id: str | None,
        department: str | None,
        session_id: str | None,
        receipt_timestamp: str | None,
        extraction_status: str,
        fingerprint_commitment_status: str,
        recipient_signature_status: str,
        merkle_proof_status: str,
        ledger_quorum_status: str,
        evidence_verification_status: str,
        analysis_latency_ms: float,
        evidence_package: dict[str, Any],
        created_at: str,
    ) -> dict[str, Any]:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO forensic_investigations (
                    investigation_id, analyzed_filename, analyzed_sha256,
                    outcome, document_id, recipient_id, department, session_id,
                    extraction_status, evidence_status, analysis_latency_ms,
                    evidence_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    investigation_id,
                    filename,
                    analyzed_sha256,
                    outcome,
                    document_id,
                    recipient_id,
                    department,
                    session_id,
                    extraction_status,
                    evidence_verification_status,
                    analysis_latency_ms,
                    json.dumps(evidence_package, sort_keys=True),
                    created_at,
                ),
            )
        self.db.record_activity(
            event_type="FORENSIC_ANALYSIS",
            actor="ForensicAnalyzer",
            summary=f"Analyzed '{filename}' -> {outcome}",
            created_at=created_at,
            details={
                "investigation_id": investigation_id,
                "outcome": outcome,
                "session_id": session_id,
            },
        )
        return {
            "investigation_id": investigation_id,
            "analyzed_filename": filename,
            "analyzed_file_sha256": analyzed_sha256,
            "associated_document_id": document_id,
            "associated_recipient_id": recipient_id,
            "recipient_department": department,
            "decryption_session_id": session_id,
            "receipt_timestamp": receipt_timestamp,
            "extraction_status": extraction_status,
            "fingerprint_commitment_status": fingerprint_commitment_status,
            "recipient_signature_status": recipient_signature_status,
            "merkle_proof_status": merkle_proof_status,
            "ledger_quorum_status": ledger_quorum_status,
            "evidence_verification_status": evidence_verification_status,
            "outcome": outcome,
            "analysis_latency_ms": round(analysis_latency_ms, 2),
            "attribution_notice": ATTRIBUTION_NOTICE,
            "evidence_package": evidence_package,
            "created_at": created_at,
        }

    def get_investigation(self, investigation_id: str) -> dict[str, Any]:
        """Fetch stored forensic investigation record and evidence package."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM forensic_investigations WHERE investigation_id = ?;",
                (investigation_id,),
            ).fetchone()
        if not row:
            raise NotFoundError(f"Forensic investigation '{investigation_id}' not found.")
        evidence = json.loads(row["evidence_json"])
        summary = evidence.get("verification_summary", {})
        return {
            "investigation_id": row["investigation_id"],
            "analyzed_filename": row["analyzed_filename"],
            "analyzed_file_sha256": row["analyzed_sha256"],
            "associated_document_id": row["document_id"],
            "associated_recipient_id": row["recipient_id"],
            "recipient_department": row["department"],
            "decryption_session_id": row["session_id"],
            "receipt_timestamp": evidence.get("signed_receipt", {}).get("timestamp_utc"),
            "extraction_status": row["extraction_status"],
            "fingerprint_commitment_status": summary.get("fingerprint_commitment_status", "UNKNOWN"),
            "recipient_signature_status": summary.get("recipient_signature_status", "UNKNOWN"),
            "merkle_proof_status": summary.get("merkle_proof_status", "UNKNOWN"),
            "ledger_quorum_status": summary.get("ledger_quorum_status", "UNKNOWN"),
            "evidence_verification_status": row["evidence_status"],
            "outcome": row["outcome"],
            "analysis_latency_ms": row["analysis_latency_ms"],
            "attribution_notice": ATTRIBUTION_NOTICE,
            "evidence_package": evidence,
            "created_at": row["created_at"],
        }

    def list_investigations(self) -> list[dict[str, Any]]:
        """List forensic investigations newest-first."""
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT investigation_id FROM forensic_investigations ORDER BY created_at DESC;"
            ).fetchall()
        return [self.get_investigation(r["investigation_id"]) for r in rows]
