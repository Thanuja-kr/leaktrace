"""Downloadable forensic PDF reports and Standalone Offline Verifier (Phase 12)."""

import base64
import html
import io
import time
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from src.crypto.envelope import sha256_hex
from src.crypto.key_manager import LocalKeyStore
from src.fingerprint.decoder import decode_fingerprint_payload, verify_fingerprint_binding
from src.ledger.merkle import hash_leaf, verify_merkle_proof
from src.ledger.node import compute_entry_hash
from src.ledger.quorum import verify_quorum_certificate
from src.services.errors import CryptoError, EvidenceError, LedgerTamperError, QuorumError, WatermarkError
from src.services.receipts import receipt_digest_hex, verify_receipt_signature
from src.watermark.pdf_pipeline import extract_watermark_from_pdf


def build_forensic_pdf_report(investigation: dict[str, Any]) -> bytes:
    """Generate a printable downloadable PDF forensic attribution report via ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=42,
        title=f"LeakTrace Forensic Report {investigation['investigation_id']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LTTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "LTSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#334155"),
        spaceAfter=12,
    )
    notice_style = ParagraphStyle(
        "LTNotice",
        parent=styles["Normal"],
        fontSize=9,
        backColor=colors.HexColor("#fef3c7"),
        borderPadding=8,
        textColor=colors.HexColor("#78350f"),
        spaceAfter=12,
    )
    body_style = ParagraphStyle("LTBody", parent=styles["Normal"], fontSize=9.5, leading=13)

    story: list[Any] = [
        Paragraph("LeakTrace Forensic Attribution Report", title_style),
        Paragraph(
            f"Investigation ID: {html.escape(str(investigation['investigation_id']))} | "
            f"Generated: {html.escape(str(investigation['created_at']))}",
            subtitle_style,
        ),
        Paragraph(
            f"<b>EVIDENTIARY NOTICE:</b> {html.escape(str(investigation['attribution_notice']))}",
            notice_style,
        ),
    ]

    summary_rows = [
        ["Field", "Value"],
        ["Outcome", str(investigation["outcome"])],
        ["Analyzed File", str(investigation["analyzed_filename"])],
        ["Analyzed File SHA-256", str(investigation["analyzed_file_sha256"])],
        ["Associated Document ID", str(investigation.get("associated_document_id") or "N/A")],
        ["Associated Recipient ID", str(investigation.get("associated_recipient_id") or "N/A")],
        ["Recipient Department", str(investigation.get("recipient_department") or "N/A")],
        ["Decryption Session ID", str(investigation.get("decryption_session_id") or "N/A")],
        ["Receipt Timestamp (UTC)", str(investigation.get("receipt_timestamp") or "N/A")],
        ["Extraction Status", str(investigation["extraction_status"])],
        ["Fingerprint Commitment Status", str(investigation["fingerprint_commitment_status"])],
        ["Recipient ML-DSA-65 Signature", str(investigation["recipient_signature_status"])],
        ["Merkle Inclusion Proof", str(investigation["merkle_proof_status"])],
        ["Ledger 2-of-3 Quorum", str(investigation["ledger_quorum_status"])],
        ["Evidence Verification Status", str(investigation["evidence_verification_status"])],
    ]
    tbl = Table(summary_rows, colWidths=[175, 330])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 14))

    ev = investigation.get("evidence_package", {})
    fp_info = ev.get("recovered_fingerprint", {})
    ledger_info = ev.get("ledger_evidence", {})
    cp = ledger_info.get("signed_checkpoint") or {}
    approvals = (ledger_info.get("quorum_certificate") or {}).get("approvals", [])

    story.append(Paragraph("<b>Cryptographic Provenance Details</b>", styles["Heading3"]))
    approving_nodes = ", ".join(html.escape(str(a.get("node_id", ""))) for a in approvals) or "N/A"
    details_text = (
        f"Fingerprint ID: {html.escape(str(fp_info.get('fingerprint_id', 'N/A')))}<br/>"
        f"Fingerprint Commitment: {html.escape(str(fp_info.get('commitment_hex', 'N/A')))}<br/>"
        f"Recipient Key ID: {html.escape(str(ev.get('recipient_key_id', 'N/A')))}<br/>"
        f"Ledger Entry Hash: {html.escape(str(ledger_info.get('entry_hash', 'N/A')))}<br/>"
        f"Merkle Root: {html.escape(str(cp.get('merkle_root', 'N/A')))}<br/>"
        f"Checkpoint Hash: {html.escape(str(ledger_info.get('checkpoint_hash', 'N/A')))}<br/>"
        f"Approving Quorum Nodes: {approving_nodes}"
    )
    story.append(Paragraph(details_text, body_style))
    doc.build(story)
    return buf.getvalue()


def verify_evidence_bundle(
    evidence_package: dict[str, Any],
    trusted_recipient_public_keys: dict[str, dict[str, str]],
    trusted_node_public_keys: dict[str, bytes],
    analyzed_pdf_bytes: bytes | None = None,
    quorum_threshold: int = 2,
) -> dict[str, Any]:
    """Independently verify a LeakTrace JSON evidence package (and optional leaked PDF).

    SECURITY: Never trusts public keys provided inside `evidence_package`.
    All ML-DSA-65 signature verifications rely strictly on `trusted_recipient_public_keys`
    and `trusted_node_public_keys`.
    """
    t0 = time.perf_counter()
    if not isinstance(evidence_package, dict):
        raise EvidenceError("Evidence package must be a JSON object.")

    receipt = evidence_package.get("signed_receipt")
    receipt_sig = evidence_package.get("recipient_signature_b64")
    fp_info = evidence_package.get("recovered_fingerprint")
    ledger_ev = evidence_package.get("ledger_evidence")

    if not isinstance(receipt, dict) or not isinstance(receipt_sig, str):
        return _failed_verification(
            "Evidence package is missing signed_receipt or recipient_signature_b64.", t0
        )
    if not isinstance(fp_info, dict) or not isinstance(ledger_ev, dict):
        return _failed_verification(
            "Evidence package is missing recovered_fingerprint or ledger_evidence.", t0
        )

    recipient_id = receipt.get("recipient_id", "")
    document_id = receipt.get("document_id", "")
    session_id = receipt.get("session_id", "")

    # 1. Verify recipient ML-DSA-65 signature using independently trusted registry
    rec_sig_valid = False
    trusted_rec = trusted_recipient_public_keys.get(recipient_id)
    if trusted_rec:
        try:
            rec_pk = base64.b64decode(trusted_rec["dsa_public_key_b64"].encode("ascii"))
            verify_receipt_signature(
                receipt=receipt,
                signature_b64=receipt_sig,
                recipient_dsa_public_key=rec_pk,
                expected_key_id=trusted_rec["dsa_key_id"],
            )
            rec_sig_valid = True
        except (CryptoError, Exception):
            rec_sig_valid = False

    # 2. Verify fingerprint payload & commitment binding
    commitment_valid = False
    decoded_fp = None
    try:
        payload_bytes = bytes.fromhex(fp_info.get("payload_hex", ""))
        decoded_fp = decode_fingerprint_payload(payload_bytes)
        commitment_valid = verify_fingerprint_binding(
            decoded=decoded_fp,
            document_id=document_id,
            session_id=session_id,
            expected_commitment=receipt.get("fingerprint_commitment", ""),
        )
    except Exception:
        commitment_valid = False

    # 3. Verify cryptographic binding between signed_receipt and ledger entry/leaf hashes
    entry_binding_valid = False
    merkle_valid = False
    quorum_valid = False
    quorum_cert = ledger_ev.get("quorum_certificate") or {}
    merkle_proof = ledger_ev.get("merkle_inclusion_proof") or quorum_cert.get("merkle_proof")
    checkpoint = ledger_ev.get("signed_checkpoint") or quorum_cert.get("checkpoint") or {}
    leaf_hash = ledger_ev.get("merkle_leaf_hash", "")
    entry_hash = ledger_ev.get("entry_hash", "")
    seq_index = ledger_ev.get("seq_index")
    prev_entry_hash = ledger_ev.get("prev_entry_hash")

    try:
        if (
            isinstance(seq_index, int)
            and not isinstance(seq_index, bool)
            and seq_index >= 0
            and isinstance(prev_entry_hash, str)
            and len(prev_entry_hash) == 64
            and isinstance(entry_hash, str)
            and isinstance(leaf_hash, str)
        ):
            receipt_hash = receipt_digest_hex(receipt)
            expected_entry_hash = compute_entry_hash(
                seq_index=seq_index,
                prev_entry_hash=prev_entry_hash,
                receipt_sha256=receipt_hash,
                recipient_signature_b64=receipt_sig,
            )
            expected_leaf_hash = hash_leaf(expected_entry_hash)
            entry_binding_valid = (
                expected_entry_hash == entry_hash and expected_leaf_hash == leaf_hash
            )
    except Exception:
        entry_binding_valid = False

    # 4. Verify Merkle inclusion proof & 2-of-3 quorum signatures bound to that exact leaf
    consistent_proof_and_cp = (
        isinstance(quorum_cert, dict)
        and isinstance(merkle_proof, dict)
        and isinstance(checkpoint, dict)
        and (ledger_ev.get("signed_checkpoint") is None or ledger_ev.get("signed_checkpoint") == quorum_cert.get("checkpoint"))
        and (ledger_ev.get("merkle_inclusion_proof") is None or ledger_ev.get("merkle_inclusion_proof") == quorum_cert.get("merkle_proof"))
        and merkle_proof.get("leaf_index") == seq_index
    )

    try:
        if entry_binding_valid and consistent_proof_and_cp and leaf_hash and checkpoint.get("merkle_root"):
            verify_merkle_proof(
                leaf_hash=leaf_hash,
                proof=merkle_proof,
                expected_root=checkpoint["merkle_root"],
            )
            merkle_valid = True
    except (LedgerTamperError, Exception):
        merkle_valid = False

    try:
        if entry_binding_valid and consistent_proof_and_cp and quorum_cert and trusted_node_public_keys:
            verify_quorum_certificate(
                quorum_cert=quorum_cert,
                trusted_node_public_keys=trusted_node_public_keys,
                expected_leaf_hash=leaf_hash,
                threshold=quorum_threshold,
            )
            quorum_valid = True
    except (QuorumError, LedgerTamperError, CryptoError, Exception):
        quorum_valid = False

    evidence_record_valid = bool(
        rec_sig_valid and commitment_valid and entry_binding_valid and merkle_valid and quorum_valid
    )

    # 4. Optional leaked PDF verification (strictly separated from record verification!)
    analyzed_file_supplied = analyzed_pdf_bytes is not None
    analyzed_file_hash_match: bool | None = None
    analyzed_file_watermark_match: bool | None = None
    analyzed_file_verified: bool | None = None
    computed_file_sha256: str | None = None

    if analyzed_pdf_bytes is not None:
        computed_file_sha256 = sha256_hex(analyzed_pdf_bytes)
        analyzed_file_hash_match = (
            computed_file_sha256 == evidence_package.get("analyzed_file_sha256")
        )
        try:
            ext = extract_watermark_from_pdf(analyzed_pdf_bytes)
            analyzed_file_watermark_match = (
                decoded_fp is not None and ext.decoded.fingerprint_id == decoded_fp.fingerprint_id
            )
        except (WatermarkError, Exception):
            analyzed_file_watermark_match = False
        analyzed_file_verified = bool(analyzed_file_hash_match and analyzed_file_watermark_match)

    if not evidence_record_valid:
        final_status = "REJECTED"
    elif analyzed_file_supplied and not analyzed_file_verified:
        final_status = "RECORD_VALID_FILE_MISMATCH"
    elif analyzed_file_supplied and analyzed_file_verified:
        final_status = "VERIFIED_WITH_FILE"
    else:
        final_status = "VERIFIED_RECORD_ONLY"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "final_status": final_status,
        "evidence_record_valid": evidence_record_valid,
        "recipient_signature_valid": rec_sig_valid,
        "fingerprint_commitment_valid": commitment_valid,
        "entry_binding_valid": entry_binding_valid,
        "merkle_proof_valid": merkle_valid,
        "quorum_valid": quorum_valid,
        "evidence_integrity_valid": evidence_record_valid,
        "analyzed_file_supplied": analyzed_file_supplied,
        "analyzed_file_sha256": computed_file_sha256,
        "analyzed_file_hash_match": analyzed_file_hash_match,
        "analyzed_file_watermark_match": analyzed_file_watermark_match,
        "analyzed_file_verified": analyzed_file_verified,
        "associated_document_id": document_id or None,
        "associated_recipient_id": recipient_id or None,
        "decryption_session_id": session_id or None,
        "verification_latency_ms": round(elapsed_ms, 2),
        "reason": None if evidence_record_valid else "One or more cryptographic or ledger checks failed.",
    }


def _failed_verification(reason: str, start_time: float) -> dict[str, Any]:
    return {
        "final_status": "REJECTED",
        "evidence_record_valid": False,
        "recipient_signature_valid": False,
        "fingerprint_commitment_valid": False,
        "entry_binding_valid": False,
        "merkle_proof_valid": False,
        "quorum_valid": False,
        "evidence_integrity_valid": False,
        "analyzed_file_supplied": False,
        "analyzed_file_sha256": None,
        "analyzed_file_hash_match": None,
        "analyzed_file_watermark_match": None,
        "analyzed_file_verified": None,
        "associated_document_id": None,
        "associated_recipient_id": None,
        "decryption_session_id": None,
        "verification_latency_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
        "reason": reason,
    }


def verify_using_local_trust_store(
    evidence_package: dict[str, Any],
    key_store: LocalKeyStore,
    analyzed_pdf_bytes: bytes | None = None,
    quorum_threshold: int = 2,
) -> dict[str, Any]:
    """Load independently stored trusted public keys from disk and run standalone verification."""
    registry = key_store.load_trusted_public_registry()
    trusted_nodes = {
        nid: base64.b64decode(meta["public_key_b64"].encode("ascii"))
        for nid, meta in registry["ledger_nodes"].items()
    }
    return verify_evidence_bundle(
        evidence_package=evidence_package,
        trusted_recipient_public_keys=registry["recipients"],
        trusted_node_public_keys=trusted_nodes,
        analyzed_pdf_bytes=analyzed_pdf_bytes,
        quorum_threshold=quorum_threshold,
    )
