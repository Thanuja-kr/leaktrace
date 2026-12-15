"""Integration & security validation tests for Phases 9-12, 14, and 15."""

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pymupdf
import pytest
from typer.testing import CliRunner

from src.cli.verify import cli_app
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

    # Empty file upload rejected
    empty_resp = api_client.post(
        "/api/documents/distribute",
        data={"title": "Empty File", "recipient_ids": "recipient-a"},
        files={"file": ("empty.pdf", b"", "application/pdf")},
    )
    assert empty_resp.status_code == 400

    # Password-protected / encrypted PDF rejected
    enc_doc = pymupdf.open()
    enc_doc.new_page().insert_text((72, 72), "Protected")
    enc_bytes = enc_doc.tobytes(encryption=pymupdf.PDF_ENCRYPT_AES_256, user_pw="secret", owner_pw="owner")
    enc_doc.close()
    enc_resp = api_client.post(
        "/api/documents/distribute",
        data={"title": "Encrypted Input", "recipient_ids": "recipient-a"},
        files={"file": ("locked.pdf", enc_bytes, "application/pdf")},
    )
    assert enc_resp.status_code == 400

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


def test_multi_session_forensics_and_evidence_substitution_rejection(
    api_client: TestClient,
) -> None:
    """Earlier sessions remain analyzable after later commits, and receipt/quorum mix-and-match is rejected."""
    api_client.post("/api/recipients/demo")
    pdf_bytes = generate_demo_directive_pdf()
    doc_id = api_client.post(
        "/api/documents/distribute",
        data={"title": "Multi-Session Directive", "recipient_ids": "recipient-a,recipient-b"},
        files={"file": ("multi.pdf", pdf_bytes, "application/pdf")},
    ).json()["document"]["document_id"]

    # Execute three decryption sessions sequentially across recipients
    s1 = api_client.post("/api/decryption/sessions", json={"document_id": doc_id, "recipient_id": "recipient-a"}).json()["session"]
    s2 = api_client.post("/api/decryption/sessions", json={"document_id": doc_id, "recipient_id": "recipient-b"}).json()["session"]
    s3 = api_client.post("/api/decryption/sessions", json={"document_id": doc_id, "recipient_id": "recipient-a"}).json()["session"]
    assert s1["fingerprint_id"] != s3["fingerprint_id"]

    # Analyze Session 1 AFTER Sessions 2 and 3 have grown the ledger Merkle tree
    pdf1 = api_client.get(f"/api/decryption/sessions/{s1['session_id']}/download").content
    inv1 = api_client.post("/api/forensics/analyze", files={"file": ("leak1.pdf", pdf1, "application/pdf")}).json()["investigation"]
    assert inv1["outcome"] == "MATCHED_COPY"
    assert inv1["associated_recipient_id"] == "recipient-a"
    assert inv1["decryption_session_id"] == s1["session_id"]
    assert inv1["merkle_proof_status"] == "VALID"
    assert inv1["ledger_quorum_status"] == "VALID"

    # Analyze Session 2 as well
    pdf2 = api_client.get(f"/api/decryption/sessions/{s2['session_id']}/download").content
    inv2 = api_client.post("/api/forensics/analyze", files={"file": ("leak2.pdf", pdf2, "application/pdf")}).json()["investigation"]
    assert inv2["outcome"] == "MATCHED_COPY"
    assert inv2["associated_recipient_id"] == "recipient-b"
    assert inv2["decryption_session_id"] == s2["session_id"]

    # Mix-and-match substitution attack: pair Session 1 receipt+fingerprint with Session 2 ledger_evidence
    ev_mix = copy.deepcopy(inv2["evidence_package"])
    ev_mix["signed_receipt"] = inv1["evidence_package"]["signed_receipt"]
    ev_mix["recipient_signature_b64"] = inv1["evidence_package"]["recipient_signature_b64"]
    ev_mix["recovered_fingerprint"] = inv1["evidence_package"]["recovered_fingerprint"]

    ver_mix = api_client.post(
        "/api/verifier/verify",
        files={"evidence_file": ("mixed.json", json.dumps(ev_mix).encode("utf-8"), "application/json")},
    ).json()["verification"]
    assert ver_mix["final_status"] == "REJECTED"
    assert ver_mix["evidence_record_valid"] is False
    assert ver_mix["entry_binding_valid"] is False


def test_revocation_ciphertext_tamper_api_validation_and_cli_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test revocation enforcement, disk ciphertext tamper rejection, API validation, and CLI verifier."""
    monkeypatch.setenv("LEAKTRACE_ROOT_DIR", str(tmp_path))
    monkeypatch.setenv("LEAKTRACE_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("LEAKTRACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LEAKTRACE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LEAKTRACE_DB_PATH", str(tmp_path / "runtime" / "leaktrace.db"))
    clear_settings_cache()

    pdf_bytes = generate_demo_directive_pdf()
    app = create_app()
    with TestClient(app) as client:
        client.post("/api/recipients/demo")
        dist = client.post(
            "/api/documents/distribute",
            data={"title": "Revocation & Validation Doc", "recipient_ids": "recipient-a,recipient-b"},
            files={"file": ("doc.pdf", pdf_bytes, "application/pdf")},
        ).json()["document"]
        doc_id = dist["document_id"]

        # Revoke recipient-b -> cannot decrypt already-distributed document and cannot be distributed new docs
        rev_resp = client.post("/api/recipients/recipient-b/revoke")
        assert rev_resp.status_code == 200
        blocked_dec = client.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-b"},
        )
        assert blocked_dec.status_code == 403

        blocked_dist = client.post(
            "/api/documents/distribute",
            data={"title": "Blocked Dist", "recipient_ids": "recipient-b"},
            files={"file": ("doc.pdf", pdf_bytes, "application/pdf")},
        )
        assert blocked_dist.status_code == 403

        # Invalid recipient identity and API validation errors
        assert client.post("/api/decryption/sessions", json={"document_id": doc_id, "recipient_id": "no-such-user"}).status_code == 404
        assert client.get("/api/documents/doc-nonexistent").status_code == 404
        assert client.get("/api/forensics/investigations/inv-nonexistent").status_code == 404
        assert client.post(
            "/api/documents/distribute",
            data={"title": "Bad JSON", "recipient_ids": "[bad-json"},
            files={"file": ("doc.pdf", pdf_bytes, "application/pdf")},
        ).status_code == 400
        assert client.post(
            "/api/verifier/verify",
            files={"evidence_file": ("bad.json", b"{not-json", "application/json")},
        ).status_code == 400

        # Valid session + evidence export for CLI verifier tests
        ok_dec = client.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-a"},
        )
        assert ok_dec.status_code == 201
        sess_id = ok_dec.json()["session"]["session_id"]
        marked_pdf = client.get(f"/api/decryption/sessions/{sess_id}/download").content
        inv = client.post(
            "/api/forensics/analyze",
            files={"file": ("marked.pdf", marked_pdf, "application/pdf")},
        ).json()["investigation"]

        ev_path = tmp_path / "evidence.json"
        pdf_path = tmp_path / "marked.pdf"
        unmarked_path = tmp_path / "unmarked.pdf"
        ev_path.write_text(json.dumps(inv["evidence_package"]), encoding="utf-8")
        pdf_path.write_bytes(marked_pdf)
        unmarked_path.write_bytes(_make_unmarked_pdf())

        runner = CliRunner()
        cli_ok = runner.invoke(cli_app, [str(ev_path), "--pdf", str(pdf_path), "--keys-dir", str(tmp_path / "runtime" / "keys")])
        assert cli_ok.exit_code == 0
        assert "VERIFIED_WITH_FILE" in cli_ok.stdout

        cli_mismatch = runner.invoke(cli_app, [str(ev_path), "--pdf", str(unmarked_path), "--keys-dir", str(tmp_path / "runtime" / "keys")])
        assert cli_mismatch.exit_code == 1
        assert "RECORD_VALID_FILE_MISMATCH" in cli_mismatch.stdout

        # Tamper .enc ciphertext on disk -> decryption must reject cleanly
        enc_path = tmp_path / "runtime" / "packages" / f"{doc_id}.enc"
        enc_data = bytearray(enc_path.read_bytes())
        enc_data[0] ^= 0xFF
        enc_path.write_bytes(bytes(enc_data))
        tamper_dec = client.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": "recipient-a"},
        )
        assert tamper_dec.status_code == 400

    clear_settings_cache()
