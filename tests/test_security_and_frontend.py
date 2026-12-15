"""Security boundary, frontend routes, unknown fingerprint, and 20-trial validation tests (Phase 16)."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from src.fingerprint.generator import generate_session_fingerprint
from src.services.config import clear_settings_cache
from src.services.demo import generate_demo_directive_pdf
from src.services.main import create_app
from src.watermark.pdf_pipeline import embed_watermark_into_pdf


@pytest.fixture()
def isolated_app_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("LEAKTRACE_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("LEAKTRACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LEAKTRACE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LEAKTRACE_DB_PATH", str(tmp_path / "runtime" / "leaktrace.db"))
    clear_settings_cache()
    app = create_app()
    with TestClient(app) as client:
        yield client
    clear_settings_cache()


def test_frontend_routes_and_private_storage_not_exposed(isolated_app_client: TestClient) -> None:
    """Dashboard and static assets load cleanly; databases and private keys are never exposed."""
    root = isolated_app_client.get("/")
    assert root.status_code == 200
    assert "LeakTrace" in root.text

    css = isolated_app_client.get("/static/css/styles.css")
    assert css.status_code == 200
    js = isolated_app_client.get("/static/js/app.js")
    assert js.status_code == 200
    svg = isolated_app_client.get("/static/assets/shield.svg")
    assert svg.status_code == 200

    # Ensure no external CDN links exist in frontend HTML
    assert "https://" not in root.text.lower()
    assert "http://" not in root.text.lower()

    # Ensure database and key paths are never served via static routes
    for forbidden_probe in ("/runtime/leaktrace.db", "/static/runtime/leaktrace.db", "/keys/"):
        resp = isolated_app_client.get(forbidden_probe)
        assert resp.status_code == 404

    # Ensure frontend JavaScript never contains secret keys or private storage patterns
    assert "secret_key" not in js.text
    assert ".sk" not in js.text
    assert "ml_kem_768.sk" not in js.text
    assert "ml_dsa_65.sk" not in js.text


def test_unknown_fingerprint_handled_as_invalid_evidence(isolated_app_client: TestClient) -> None:
    """A PDF carrying an uncommitted/unknown watermark fingerprint returns INVALID_EVIDENCE."""
    base_pdf = generate_demo_directive_pdf()
    rogue_fp = generate_session_fingerprint("doc-rogue", "sess-rogue")
    marked = embed_watermark_into_pdf(base_pdf, rogue_fp.payload)

    resp = isolated_app_client.post(
        "/api/forensics/analyze",
        files={"file": ("rogue_marked.pdf", marked.marked_pdf_bytes, "application/pdf")},
    )
    assert resp.status_code == 201
    inv = resp.json()["investigation"]
    assert inv["extraction_status"] == "EXTRACTED"
    assert inv["fingerprint_commitment_status"] == "UNKNOWN_FINGERPRINT"
    assert inv["outcome"] == "INVALID_EVIDENCE"


def test_twenty_synthetic_end_to_end_trials_uniqueness_and_attribution(
    isolated_app_client: TestClient,
) -> None:
    """Execute 20 sequential synthetic end-to-end trials verifying uniqueness and exact session match."""
    isolated_app_client.post("/api/recipients/demo")
    sample_pdf = generate_demo_directive_pdf()
    dist_resp = isolated_app_client.post(
        "/api/documents/distribute",
        data={
            "title": "20-Trial Synthetic Evaluation",
            "recipient_ids": "recipient-a,recipient-b,recipient-c",
        },
        files={"file": ("LeakTrace_Demo_Directive.pdf", sample_pdf, "application/pdf")},
    )
    assert dist_resp.status_code == 201
    doc_id = dist_resp.json()["document"]["document_id"]

    recipients = ("recipient-a", "recipient-b", "recipient-c")
    seen_session_ids: set[str] = set()
    seen_fingerprints: set[str] = set()

    for idx in range(20):
        rec_id = recipients[idx % len(recipients)]
        dec_resp = isolated_app_client.post(
            "/api/decryption/sessions",
            json={"document_id": doc_id, "recipient_id": rec_id},
        )
        assert dec_resp.status_code == 201
        sess = dec_resp.json()["session"]
        assert sess["state"] == "RELEASED"
        assert sess["session_id"] not in seen_session_ids
        assert sess["fingerprint_id"] not in seen_fingerprints
        seen_session_ids.add(sess["session_id"])
        seen_fingerprints.add(sess["fingerprint_id"])

        dl = isolated_app_client.get(dec_resp.json()["download_url"])
        assert dl.status_code == 200

        ana = isolated_app_client.post(
            "/api/forensics/analyze",
            files={"file": (f"trial_{idx + 1}.pdf", dl.content, "application/pdf")},
        )
        assert ana.status_code == 201
        inv = ana.json()["investigation"]
        assert inv["outcome"] == "MATCHED_COPY"
        assert inv["associated_recipient_id"] == rec_id
        assert inv["decryption_session_id"] == sess["session_id"]

    assert len(seen_session_ids) == 20
    assert len(seen_fingerprints) == 20
