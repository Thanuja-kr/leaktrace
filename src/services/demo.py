"""Automatic synthetic demonstration generator and real end-to-end runner (Phase 15)."""

from datetime import datetime, timezone
import io
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from src.crypto.key_manager import LocalKeyStore
from src.services.config import Settings
from src.services.decryption import DecryptionService
from src.services.distribution import DistributionService
from src.services.evidence import verify_using_local_trust_store
from src.services.forensics import ForensicAnalyzerService
from src.services.recipients import RecipientService

DEMO_PDF_FILENAME = "LeakTrace_Demo_Directive.pdf"


def generate_demo_directive_pdf(save_path: Path | None = None) -> bytes:
    """Create the synthetic academic demonstration PDF LeakTrace_Demo_Directive.pdf."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=48,
        rightMargin=48,
        topMargin=48,
        bottomMargin=48,
        title="LeakTrace Synthetic Demo Directive",
    )
    styles = getSampleStyleSheet()
    banner_style = ParagraphStyle(
        "DemoBanner",
        parent=styles["Normal"],
        fontSize=10,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#7f1d1d"),
        backColor=colors.HexColor("#fee2e2"),
        borderPadding=8,
        spaceAfter=14,
    )
    h1 = ParagraphStyle(
        "DemoH1",
        parent=styles["Heading1"],
        fontSize=17,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=8,
    )
    body = ParagraphStyle("DemoBody", parent=styles["Normal"], fontSize=10.5, leading=15, spaceAfter=10)

    story = [
        Paragraph("SYNTHETIC TEST DOCUMENT — FOR ACADEMIC DEMONSTRATION ONLY.", banner_style),
        Paragraph("LeakTrace Controlled Distribution Directive (SIH26237 MVP)", h1),
        Paragraph(
            f"Issued (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}<br/>"
            "Classification: SYNTHETIC ACADEMIC ARTIFACT (NON-OPERATIONAL)",
            body,
        ),
        Paragraph(
            "This synthetic multi-department directive validates LeakTrace end-to-end security controls: "
            "single-pass AES-256-GCM payload encryption, per-recipient ML-KEM-768 + HKDF-SHA256 key wrapping, "
            "ML-DSA-65 signed decryption receipts committed to a three-node SQLite ledger under 2-of-3 quorum, "
            "and blind DCT + Reed-Solomon decryption-time forensic watermarking.",
            body,
        ),
        Spacer(1, 8),
        Table(
            [
                ["Control Layer", "Mechanism", "Verification Property"],
                ["Document Confidentiality", "AES-256-GCM (256-bit CEK, 96-bit nonce)", "Single ciphertext shared across recipients"],
                ["Post-Quantum Key Exchange", "ML-KEM-768 (FIPS 203) + HKDF-SHA256", "Recipient- and document-bound capsules"],
                ["Receipt & Ledger Integrity", "ML-DSA-65 (FIPS 204) + 3-Node Merkle Quorum", "2-of-3 quorum required prior to key release"],
                ["Forensic Attribution", "8x8 YCrCb DCT + RS(32,16) ECC", "Blind extraction bound to copy & session"],
            ],
            colWidths=[135, 195, 175],
            style=TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            ),
        ),
        Spacer(1, 14),
        Paragraph(
            "Evidentiary Disclaimer: Any downstream forensic attribution derived from this synthetic test "
            "identifies only the associated copy and decryption session record, not personal guilt.",
            body,
        ),
    ]
    doc.build(story)
    pdf_bytes = buf.getvalue()
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        save_path.write_bytes(pdf_bytes)
    return pdf_bytes


def run_automated_demo(
    settings: Settings,
    key_store: LocalKeyStore,
    recipient_service: RecipientService,
    distribution_service: DistributionService,
    decryption_service: DecryptionService,
    forensic_service: ForensicAnalyzerService,
) -> dict[str, Any]:
    """Execute real end-to-end LeakTrace MVP workflow using synthetic LeakTrace_Demo_Directive.pdf."""
    # 1. Initialize three demonstration recipients
    recipients = recipient_service.ensure_demo_recipients()
    # Ensure Recipient A is authorized even if manually revoked earlier during testing
    recipient_service.authorize_recipient("recipient-a")
    authorized_ids = [r["recipient_id"] for r in recipient_service.list_recipients() if r["authorized"]]
    if "recipient-a" not in authorized_ids:
        authorized_ids.insert(0, "recipient-a")

    # 2. Generate synthetic sample PDF
    sample_path = settings.data_dir / DEMO_PDF_FILENAME
    pdf_bytes = generate_demo_directive_pdf(save_path=sample_path)

    # 3. Distribute encrypted PDF to authorized recipients
    dist_doc = distribution_service.distribute_pdf(
        pdf_bytes=pdf_bytes,
        original_filename=DEMO_PDF_FILENAME,
        title="LeakTrace Demo Directive (Synthetic)",
        recipient_ids=authorized_ids,
    )

    # 4. Run legitimate decryption session for Recipient A (signs, commits 2-of-3, embeds watermark)
    session = decryption_service.execute_decryption_session(
        document_id=dist_doc["document_id"],
        recipient_id="recipient-a",
    )
    marked_pdf_bytes, marked_filename = decryption_service.get_marked_pdf_bytes(session["session_id"])

    # 5. Analyze the marked PDF in the Forensic Analyzer
    investigation = forensic_service.analyze_pdf(
        pdf_bytes=marked_pdf_bytes,
        filename=marked_filename,
    )

    # 6. Independently verify the generated evidence package + marked PDF
    verification = verify_using_local_trust_store(
        evidence_package=investigation["evidence_package"],
        key_store=key_store,
        analyzed_pdf_bytes=marked_pdf_bytes,
        quorum_threshold=settings.quorum_threshold,
    )

    return {
        "demo_status": "COMPLETED",
        "sample_pdf_filename": DEMO_PDF_FILENAME,
        "recipients_initialized": len(recipients),
        "distributed_document": dist_doc,
        "decryption_session": session,
        "forensic_investigation": investigation,
        "standalone_verification": verification,
    }
