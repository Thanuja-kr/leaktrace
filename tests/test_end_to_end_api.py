"""Integration & security validation tests for Phases 9-12, 14, and 15."""

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pymupdf
import pytest

from src.services.config import clear_settings_cache
from src.services.demo import generate_demo_directive_pdf
from src.services.main import create_app


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Create isolated TestClient with fresh SQLite DB, ledger DBs, and local keystore."""
    monkeypatch.setenv("LEAKTRACE_ROOT_DIR", str(tmp_path))
    monkeypatch.setenv("LEAKTRACE_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("LEAKTRACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LEAKTRACE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LEAKTRACE_DB_PATH", str(tmp_path / "runtime" / "leaktrace.db"))
    clear_settings_cache()
    app = create_app()
    with TestClient(app) as client:
        yield client
    clear_settings_cache()


def _make_unmarked_pdf() -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((60, 80), "SYNTHETIC UNMARKED TEST DOCUMENT", fontsize=14)
    data = doc.tobytes()
    doc.close()
    return data


def test_pdf_upload_validation_and_path_traversal_safety(api_client: TestClient) -> None:
    """Reject non-PDF uploads and sanitize dangerous upload filenames."""
    api_client.post("/api/recipients/demo")

    bad_resp = api_client.post(
        "/api/documents/distribute",
        data={"title": "Invalid File", "recipient_ids": "recipient-a"},
        files={"file": ("evil.exe", b"MZ\x90\x00not a pdf", "application/octet-stream")},
    )
    assert bad_resp.status_code == 400

    pdf_bytes = generate_demo_directive_pdf()
    ok_resp = api_client.post(
        "/api/documents/distribute",
        data={"title": "Safe Distribution", "recipient_ids": "recipient-a,recipient-b"},
        files={"file": ("../../etc/passwd/../../secret.pdf", pdf_bytes, "application/pdf")},
    )
    assert ok_resp.status_code == 201
    doc = ok_resp.json()["document"]
    assert ".." not in doc["original_filename"]
    assert "/" not in doc["original_filename"]
    assert "\\" not in doc["original_filename"]
    assert len(doc["capsules"]) == 2


def test_complete_end_to_end_demo_forensics_verifier_and_tamper_rejection(
    api_client: TestClient,
) -> None:
    """Run automated demo, verify marked PDF forensics, PDF report, verifier, and tampering."""
    resp = api_client.post("/api/demo/run")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["demo_status"] == "COMPLETED"
    assert payload["recipients_initialized"] == 3

    sess = payload["decryption_session"]
    assert sess["state"] == "RELEASED"

    inv = payload["forensic_investigation"]
    assert inv["outcome"] == "MATCHED_COPY"
    assert inv["associated_recipient_id"] == "recipient-a"
    assert inv["decryption_session_id"] == sess["session_id"]
    assert inv["recipient_signature_status"] == "VALID"
    assert inv["merkle_proof_status"] == "VALID"
    assert inv["ledger_quorum_status"] == "VALID"
    assert "not standalone proof of personal guilt" in inv["attribution_notice"].lower()

    ver = payload["standalone_verification"]
    assert ver["final_status"] == "VERIFIED_WITH_FILE"
    assert ver["evidence_record_valid"] is True
    assert ver["analyzed_file_verified"] is True

    # Download marked PDF & PDF report & JSON evidence
    dl_pdf = api_client.get(f"/api/decryption/sessions/{sess['session_id']}/download")
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF-")

    dl_report = api_client.get(f"/api/forensics/investigations/{inv['investigation_id']}/report.pdf")
    assert dl_report.status_code == 200
    assert dl_report.content.startswith(b"%PDF-")

    dl_ev = api_client.get(f"/api/forensics/investigations/{inv['investigation_id']}/evidence.json")
    assert dl_ev.status_code == 200
    ev_json = dl_ev.json()

    # Standalone verifier rejects modified evidence JSON
    tampered_ev = copy.deepcopy(ev_json)
    tampered_ev["signed_receipt"]["recipient_id"] = "recipient-b"
    bad_ver_resp = api_client.post(
        "/api/verifier/verify",
        files={
            "evidence_file": (
                "tampered.json",
                json.dumps(tampered_ev).encode("utf-8"),
                "application/json",
            ),
            "analyzed_pdf": ("marked.pdf", dl_pdf.content, "application/pdf"),
        },
    )
    assert bad_ver_resp.status_code == 200
    bad_ver = bad_ver_resp.json()["verification"]
    assert bad_ver["final_status"] == "REJECTED"
    assert bad_ver["evidence_record_valid"] is False

    # Standalone verifier detects file mismatch when given unmarked PDF alongside valid evidence
    unmarked = _make_unmarked_pdf()
    mismatch_resp = api_client.post(
        "/api/verifier/verify",
        files={
            "evidence_file": (
                "valid.json",
                json.dumps(ev_json).encode("utf-8"),
                "application/json",
            ),
            "analyzed_pdf": ("unmarked.pdf", unmarked, "application/pdf"),
        },
    )
    assert mismatch_resp.status_code == 200
    mismatch_ver = mismatch_resp.json()["verification"]
    assert mismatch_ver["evidence_record_valid"] is True
    assert mismatch_ver["analyzed_file_verified"] is False
    assert mismatch_ver["final_status"] == "RECORD_VALID_FILE_MISMATCH"

    # Forensic analyzer returns INCONCLUSIVE for unmarked PDF
    inc_resp = api_client.post(
        "/api/forensics/analyze",
        files={"file": ("unmarked.pdf", unmarked, "application/pdf")},
    )
    assert inc_resp.status_code == 201
    assert inc_resp.json()["investigation"]["outcome"] == "INCONCLUSIVE"


def test_unauthorized_decryption_quorum_block_and_restart_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify unauthorized recipient rejection, quorum failure blocking decryption, and DB persistence."""
    monkeypatch.setenv("LEAKTRACE_ROOT_DIR", str(tmp_path))
    monkeypatch.setenv("LEAKTRACE_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("LEAKTRACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LEAKTRACE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LEAKTRACE_DB_PATH", str(tmp_path / "runtime" / "leaktrace.db"))
    clear_settings_cache()

    pdf_bytes = generate_demo_directive_pdf()
    app1 = create_app()
    with TestClient(app1) as c1:
        c1.post("/api/recipients/demo")
        dist = c1.post(
            "/api/documents/distribute",
            data={"title": "Persisted Directive", "recipient_ids": "recipient-a"},
            files={"file": ("directive.pdf", pdf_bytes, "application/pdf")},
        ).json()["document"]
        doc_id = dist["document_id"]

        # Unauthorized recipient-c cannot decrypt doc distributed only to recipient-a
        unauth = c1.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-c"},
        )
        assert unauth.status_code == 404

        # Take two nodes offline -> decryption MUST be blocked by 2-of-3 quorum
        c1.post("/api/ledger/nodes/node-2/availability", json={"available": False})
        c1.post("/api/ledger/nodes/node-3/availability", json={"available": False})
        blocked = c1.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-a"},
        )
        assert blocked.status_code == 503

        # Restore node-2 -> decryption succeeds (2-of-3 quorum)
        c1.post("/api/ledger/nodes/node-2/availability", json={"available": True})
        ok_dec = c1.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-a"},
        )
        assert ok_dec.status_code == 201
        sess_id = ok_dec.json()["session"]["session_id"]

    # Simulate complete backend restart with fresh FastAPI app instance
    clear_settings_cache()
    app2 = create_app()
    with TestClient(app2) as c2:
        docs = c2.get("/api/documents").json()["documents"]
        assert len(docs) == 1
        assert docs[0]["document_id"] == doc_id
        sessions = c2.get("/api/decryption/sessions").json()["sessions"]
        assert any(s["session_id"] == sess_id and s["state"] == "RELEASED" for s in sessions)
        receipts = c2.get("/api/ledger/receipts").json()["receipts"]
        assert any(r["session_id"] == sess_id for r in receipts)
    clear_settings_cache()
