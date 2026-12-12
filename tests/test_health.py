"""Phase 1 tests for FastAPI health, system status, Swagger, and SQLite initialization."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from src.services.config import clear_settings_cache
from src.services.main import create_app


@pytest.fixture()
def isolated_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Provide a TestClient backed by an isolated temporary runtime directory."""
    monkeypatch.setenv("LEAKTRACE_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("LEAKTRACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LEAKTRACE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LEAKTRACE_DB_PATH", str(tmp_path / "runtime" / "leaktrace.db"))
    clear_settings_cache()
    app = create_app()
    with TestClient(app) as client:
        yield client
    clear_settings_cache()


def test_app_metadata(isolated_client: TestClient) -> None:
    """FastAPI app exposes expected service title, version, and OpenAPI docs."""
    assert isolated_client.app.title == "LeakTrace"
    assert isolated_client.app.version == "0.1.0"
    docs_response = isolated_client.get("/docs")
    assert docs_response.status_code == 200
    openapi_response = isolated_client.get("/openapi.json")
    assert openapi_response.status_code == 200


def test_health_endpoint_returns_ok(isolated_client: TestClient) -> None:
    """GET /health returns status 'ok', service 'LeakTrace', and version '0.1.0'."""
    response = isolated_client.get("/health")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "status": "ok",
        "service": "LeakTrace",
        "version": "0.1.0",
    }


def test_system_status_endpoint_reports_initialized_sqlite(
    isolated_client: TestClient, tmp_path: Path
) -> None:
    """GET /api/system/status initializes SQLite and reports live table counts."""
    response = isolated_client.get("/api/system/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "LeakTrace"
    assert payload["version"] == "0.1.0"
    assert payload["database_ready"] is True
    assert payload["quorum_threshold"] == 2
    assert payload["counts"]["recipients"] == 0
    assert (tmp_path / "runtime" / "leaktrace.db").exists()
