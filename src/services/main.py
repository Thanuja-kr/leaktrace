"""FastAPI application entrypoint and complete REST API wiring for LeakTrace."""

from contextlib import asynccontextmanager
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
from typing import Any, AsyncIterator

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.crypto.key_manager import LocalKeyStore
from src.ledger.coordinator import LedgerCoordinator
from src.services.config import Settings, get_settings
from src.services.database import Database
from src.services.decryption import DecryptionService
from src.services.demo import DEMO_PDF_FILENAME, generate_demo_directive_pdf, run_automated_demo
from src.services.distribution import DistributionService, sanitize_filename
from src.services.errors import EvidenceError, ValidationError, register_exception_handlers
from src.services.evidence import build_forensic_pdf_report, verify_using_local_trust_store
from src.services.forensics import ForensicAnalyzerService
from src.services.recipients import RecipientService
from src.services.sessions import SessionManager

OPENAPI_TAGS = [
    {"name": "system", "description": "Service health, system status, and dashboard metrics."},
    {"name": "recipients", "description": "Recipient registration, authorization, and revocation."},
    {"name": "distribution", "description": "Single-ciphertext AES-GCM PDF encryption and ML-KEM capsules."},
    {"name": "decryption", "description": "Signed decryption receipts, ledger gating, and watermarking."},
    {"name": "ledger", "description": "Three-node permissioned ledger status, quorum, and Merkle proofs."},
    {"name": "forensics", "description": "Blind watermark extraction, attribution, reports, and verifier."},
    {"name": "demo", "description": "Automated synthetic demonstration and empirical research benchmarks."},
]


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str


class SystemStatusResponse(BaseModel):
    status: str
    service: str
    version: str
    protocol_version: str
    python_version: str
    database_ready: bool
    ledger_mode: str
    quorum_threshold: int
    timestamp_utc: str
    counts: dict[str, int]


class RegisterRecipientRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(..., min_length=1, max_length=80)
    recipient_id: str | None = None


class DecryptionRequest(BaseModel):
    document_id: str
    recipient_id: str


class NodeAvailabilityRequest(BaseModel):
    available: bool


class ServiceContainer:
    """Instantiates cohesive service objects bound to active settings."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.settings.ensure_directories()
        self.db = Database(settings.db_path)
        self.db.initialize()
        self.key_store = LocalKeyStore(settings.keys_dir)
        self.recipients = RecipientService(db=self.db, key_store=self.key_store)
        self.ledger = LedgerCoordinator(
            ledger_dir=settings.ledger_dir,
            key_store=self.key_store,
            threshold=settings.quorum_threshold,
            node_urls=settings.ledger_node_urls,
        )
        self.distribution = DistributionService(
            db=self.db,
            settings=self.settings,
            recipient_service=self.recipients,
        )
        self.sessions = SessionManager(db=self.db)
        self.decryption = DecryptionService(
            db=self.db,
            settings=self.settings,
            key_store=self.key_store,
            recipient_service=self.recipients,
            distribution_service=self.distribution,
            session_manager=self.sessions,
            ledger_coordinator=self.ledger,
        )
        self.forensics = ForensicAnalyzerService(
            db=self.db,
            settings=self.settings,
            key_store=self.key_store,
            ledger_coordinator=self.ledger,
        )


def _get_services() -> ServiceContainer:
    return ServiceContainer(get_settings())


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Initialize runtime directories, SQLite tables, and ledger nodes on startup."""
    container = _get_services()
    application.state.settings = container.settings
    application.state.db = container.db
    try:
        yield
    finally:
        from src.services.v2_api import shutdown
        shutdown()


def _parse_recipient_ids(raw_value: str) -> list[str]:
    stripped = raw_value.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError as exc:
            raise ValidationError("Invalid JSON array for recipient_ids.") from exc
    return [part.strip() for part in stripped.split(",") if part.strip()]


def _load_benchmark_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def create_app() -> FastAPI:
    """Create and configure the LeakTrace FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.service_name,
        version=settings.service_version,
        description=(
            "Offline post-quantum secure multi-recipient document distribution and "
            "decryption-time forensic leak attribution system (LeakTrace)."
        ),
        openapi_tags=OPENAPI_TAGS,
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    register_exception_handlers(application)

    @application.get("/docs",include_in_schema=False)
    @application.get("/redoc",include_in_schema=False)
    def local_reference():
        import html
        entries = "".join(f"<li><code>{method.upper()} {html.escape(route)}</code> — {html.escape(op.get('summary',''))}</li>"
                          for route,methods in application.openapi()["paths"].items()
                          for method,op in methods.items() if isinstance(op,dict))
        return HTMLResponse(f'<title>LeakTrace API</title><link rel="stylesheet" href="/static/css/styles.css"><main><h1>LeakTrace API</h1><a href="/openapi.json">OpenAPI schema</a><ul>{entries}</ul></main>')


    # Serve ONLY local frontend static assets (never runtime/, keys/, or SQLite DBs)
    frontend_dir = settings.frontend_dir
    if frontend_dir.exists():
        for sub in ("css", "js", "assets"):
            sub_path = frontend_dir / sub
            if sub_path.exists():
                application.mount(f"/static/{sub}", StaticFiles(directory=str(sub_path)), name=f"static-{sub}")

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_dashboard() -> Response:
        index_path = get_settings().frontend_dir / "index.html"
        if index_path.exists():
            return FileResponse(index_path, media_type="text/html")
        return HTMLResponse(
            "<html><body><h1>LeakTrace API</h1><p>Swagger UI available at <a href='/docs'>/docs</a>.</p></body></html>"
        )

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    def health_check() -> HealthResponse:
        """Return service availability status and version metadata."""
        cfg = get_settings()
        return HealthResponse(
            status="ok",
            service=cfg.service_name,
            version=cfg.service_version,
        )

    @application.get("/api/system/status", response_model=SystemStatusResponse, tags=["system"])
    def system_status() -> SystemStatusResponse:
        """Return live backend readiness, database connectivity, and table counts."""
        svc = _get_services()
        db_ok = svc.db.is_healthy()
        counts = svc.db.get_counts() if db_ok else {}
        return SystemStatusResponse(
            status="ok" if db_ok else "degraded",
            service=svc.settings.service_name,
            version=svc.settings.service_version,
            protocol_version=svc.settings.protocol_version,
            python_version=platform.python_version(),
            database_ready=db_ok,
            ledger_mode=svc.settings.ledger_mode,
            quorum_threshold=svc.settings.quorum_threshold,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            counts=counts,
        )

    @application.get("/api/dashboard", tags=["system"])
    def dashboard_overview() -> dict[str, Any]:
        """Return live statistics, ledger node states, and recent activity logs."""
        svc = _get_services()
        counts = svc.db.get_counts()
        cluster = svc.ledger.check_cluster_consistency()
        committed_receipts = svc.ledger.list_committed_receipts()
        with svc.db.connect() as conn:
            activity_rows = conn.execute(
                "SELECT id, event_type, actor, summary, details_json, created_at "
                "FROM activity_logs ORDER BY id DESC LIMIT 15;"
            ).fetchall()
        recent_activity = [
            {
                "id": int(r["id"]),
                "event_type": r["event_type"],
                "actor": r["actor"],
                "summary": r["summary"],
                "details": json.loads(r["details_json"]),
                "created_at": r["created_at"],
            }
            for r in activity_rows
        ]
        return {
            "health": {
                "status": "ok" if svc.db.is_healthy() else "degraded",
                "service": svc.settings.service_name,
                "version": svc.settings.service_version,
            },
            "metrics": {
                "total_encrypted_documents": counts["documents"],
                "authorized_recipients": counts["authorized_recipients"],
                "total_recipients": counts["recipients"],
                "completed_decryption_sessions": counts["completed_sessions"],
                "committed_receipts": len(committed_receipts),
                "forensic_investigations": counts["forensic_investigations"],
            },
            "ledger_cluster": cluster,
            "recent_activity": recent_activity,
        }

    # --- Recipients (Phase 4) ---
    @application.get("/api/recipients", tags=["recipients"])
    def list_recipients() -> dict[str, Any]:
        svc = _get_services()
        return {"recipients": svc.recipients.list_recipients()}

    @application.post("/api/recipients", status_code=201, tags=["recipients"])
    def register_recipient(req: RegisterRecipientRequest) -> dict[str, Any]:
        svc = _get_services()
        rec = svc.recipients.register_recipient(
            name=req.name,
            department=req.department,
            recipient_id=req.recipient_id,
        )
        return {"recipient": rec}

    @application.post("/api/recipients/demo", tags=["recipients"])
    def seed_demo_recipients() -> dict[str, Any]:
        svc = _get_services()
        recs = svc.recipients.ensure_demo_recipients()
        return {"recipients": recs}

    @application.post("/api/recipients/{recipient_id}/revoke", tags=["recipients"])
    def revoke_recipient(recipient_id: str) -> dict[str, Any]:
        svc = _get_services()
        return {"recipient": svc.recipients.revoke_recipient(recipient_id)}

    @application.post("/api/recipients/{recipient_id}/authorize", tags=["recipients"])
    def authorize_recipient(recipient_id: str) -> dict[str, Any]:
        svc = _get_services()
        return {"recipient": svc.recipients.authorize_recipient(recipient_id)}

    # --- Distribution (Phase 9) ---
    @application.get("/api/documents", tags=["distribution"])
    def list_documents() -> dict[str, Any]:
        svc = _get_services()
        return {"documents": svc.distribution.list_documents()}

    @application.get("/api/documents/{document_id}", tags=["distribution"])
    def get_document(document_id: str) -> dict[str, Any]:
        svc = _get_services()
        return {"document": svc.distribution.get_document(document_id)}

    @application.post("/api/documents/distribute", status_code=201, tags=["distribution"])
    async def distribute_document(
        file: UploadFile = File(...),
        title: str = Form(...),
        recipient_ids: str = Form(...),
    ) -> dict[str, Any]:
        svc = _get_services()
        pdf_bytes = await file.read()
        rec_list = _parse_recipient_ids(recipient_ids)
        doc = svc.distribution.distribute_pdf(
            pdf_bytes=pdf_bytes,
            original_filename=file.filename or "document.pdf",
            title=title,
            recipient_ids=rec_list,
        )
        return {"document": doc}

    # --- Decryption Sessions (Phases 5 & 10) ---
    @application.get("/api/decryption/sessions", tags=["decryption"])
    def list_decryption_sessions() -> dict[str, Any]:
        svc = _get_services()
        return {"sessions": svc.sessions.list_sessions()}

    @application.post("/api/decryption/sessions", status_code=201, tags=["decryption"])
    def execute_decryption(req: DecryptionRequest) -> dict[str, Any]:
        svc = _get_services()
        session = svc.decryption.execute_decryption_session(
            document_id=req.document_id,
            recipient_id=req.recipient_id,
        )
        return {
            "session": session,
            "download_url": f"/api/decryption/sessions/{session['session_id']}/download",
        }

    @application.get("/api/decryption/sessions/{session_id}/download", tags=["decryption"])
    def download_marked_pdf(session_id: str) -> Response:
        svc = _get_services()
        pdf_bytes, filename = svc.decryption.get_marked_pdf_bytes(session_id)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # --- Ledger (Phase 6) ---
    @application.get("/api/ledger/nodes", tags=["ledger"])
    def ledger_nodes() -> dict[str, Any]:
        svc = _get_services()
        return svc.ledger.check_cluster_consistency()

    @application.post("/api/ledger/nodes/{node_id}/availability", tags=["ledger"])
    def toggle_ledger_node(node_id: str, req: NodeAvailabilityRequest) -> dict[str, Any]:
        svc = _get_services()
        node_status = svc.ledger.set_node_availability(node_id, req.available)
        return {
            "node": node_status,
            "cluster": svc.ledger.check_cluster_consistency(),
        }

    @application.get("/api/ledger/receipts", tags=["ledger"])
    def list_ledger_receipts() -> dict[str, Any]:
        svc = _get_services()
        return {"receipts": svc.ledger.list_committed_receipts()}

    @application.get("/api/ledger/consistency", tags=["ledger"])
    def ledger_consistency() -> dict[str, Any]:
        svc = _get_services()
        return svc.ledger.check_cluster_consistency()

    @application.get("/api/ledger/proofs/{session_id}", tags=["ledger"])
    def ledger_session_proof(session_id: str) -> dict[str, Any]:
        svc = _get_services()
        return svc.ledger.get_session_proof(session_id)

    # --- Forensics & Verifier (Phases 11 & 12) ---
    @application.get("/api/forensics/investigations", tags=["forensics"])
    def list_investigations() -> dict[str, Any]:
        svc = _get_services()
        return {"investigations": svc.forensics.list_investigations()}

    @application.post("/api/forensics/analyze", status_code=201, tags=["forensics"])
    async def analyze_leaked_pdf(file: UploadFile = File(...)) -> dict[str, Any]:
        svc = _get_services()
        pdf_bytes = await file.read()
        safe_name = sanitize_filename(file.filename or "suspected.pdf")
        inv = svc.forensics.analyze_pdf(pdf_bytes=pdf_bytes, filename=safe_name)
        return {"investigation": inv}

    @application.get("/api/forensics/investigations/{investigation_id}", tags=["forensics"])
    def get_investigation(investigation_id: str) -> dict[str, Any]:
        svc = _get_services()
        return {"investigation": svc.forensics.get_investigation(investigation_id)}

    @application.get("/api/forensics/investigations/{investigation_id}/evidence.json", tags=["forensics"])
    def download_evidence_json(investigation_id: str) -> JSONResponse:
        svc = _get_services()
        inv = svc.forensics.get_investigation(investigation_id)
        return JSONResponse(
            content=inv["evidence_package"],
            headers={
                "Content-Disposition": f'attachment; filename="leaktrace_evidence_{investigation_id}.json"'
            },
        )

    @application.get("/api/forensics/investigations/{investigation_id}/report.pdf", tags=["forensics"])
    def download_evidence_pdf(investigation_id: str) -> Response:
        svc = _get_services()
        inv = svc.forensics.get_investigation(investigation_id)
        pdf_bytes = build_forensic_pdf_report(inv)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="leaktrace_report_{investigation_id}.pdf"'
            },
        )

    @application.post("/api/verifier/verify", tags=["forensics"])
    async def verify_evidence_endpoint(
        evidence_file: UploadFile = File(...),
        analyzed_pdf: UploadFile | None = File(None),
    ) -> dict[str, Any]:
        svc = _get_services()
        raw_json = await evidence_file.read()
        try:
            evidence_pkg = json.loads(raw_json.decode("utf-8"))
        except Exception as exc:
            raise EvidenceError("Uploaded evidence file is not valid UTF-8 JSON.") from exc

        pdf_bytes: bytes | None = None
        if analyzed_pdf is not None:
            candidate_bytes = await analyzed_pdf.read()
            if candidate_bytes or analyzed_pdf.filename:
                pdf_bytes = candidate_bytes
        result = verify_using_local_trust_store(
            evidence_package=evidence_pkg,
            key_store=svc.key_store,
            analyzed_pdf_bytes=pdf_bytes,
            quorum_threshold=svc.settings.quorum_threshold,
        )
        return {"verification": result}

    # --- Demo & Research Evaluation (Phases 15 & 17) ---
    @application.post("/api/demo/run", tags=["demo"])
    def trigger_demo() -> dict[str, Any]:
        svc = _get_services()
        return run_automated_demo(
            settings=svc.settings,
            key_store=svc.key_store,
            recipient_service=svc.recipients,
            distribution_service=svc.distribution,
            decryption_service=svc.decryption,
            forensic_service=svc.forensics,
        )

    @application.get("/api/demo/sample-pdf", tags=["demo"])
    def download_sample_demo_pdf() -> Response:
        svc = _get_services()
        sample_path = svc.settings.data_dir / DEMO_PDF_FILENAME
        pdf_bytes = generate_demo_directive_pdf(save_path=sample_path)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{DEMO_PDF_FILENAME}"'},
        )

    @application.get("/api/research/metrics", tags=["demo"])
    def get_research_metrics() -> dict[str, Any]:
        """Return actual measured benchmark CSVs and runtime DB measurements (or 'Not evaluated')."""
        svc = _get_services()
        bench_dir = svc.settings.benchmarks_dir
        summary_path = bench_dir / "benchmark_summary.json"
        robustness_csv = bench_dir / "watermark_robustness.csv"
        scaling_csv = bench_dir / "ciphertext_scaling.csv"
        trials_csv = bench_dir / "e2e_trials.csv"

        summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else None
        robustness_rows = _load_benchmark_csv(robustness_csv)
        scaling_rows = _load_benchmark_csv(scaling_csv)
        trial_rows = _load_benchmark_csv(trials_csv)

        with svc.db.connect() as conn:
            sess_rows = conn.execute(
                """
                SELECT s.session_id, s.watermark_psnr, s.watermark_ber,
                       s.embed_latency_ms, s.decryption_latency_ms,
                       d.plaintext_size_bytes, d.ciphertext_size_bytes
                FROM decryption_sessions s
                JOIN documents d ON d.document_id = s.document_id
                WHERE s.state = 'RELEASED'
                ORDER BY s.created_at DESC LIMIT 20;
                """
            ).fetchall()
            inv_rows = conn.execute(
                "SELECT investigation_id, outcome, analysis_latency_ms FROM forensic_investigations ORDER BY created_at DESC LIMIT 20;"
            ).fetchall()

        runtime_sessions = [dict(r) for r in sess_rows]
        runtime_investigations = [dict(r) for r in inv_rows]

        return {
            "evaluated": summary is not None,
            "benchmark_summary": summary,
            "robustness_results": robustness_rows,
            "ciphertext_scaling": scaling_rows,
            "e2e_trials": trial_rows,
            "runtime_sessions": runtime_sessions,
            "runtime_investigations": runtime_investigations,
        }

    from src.services.v2_api import router
    application.include_router(router)
    return application


app = create_app()
