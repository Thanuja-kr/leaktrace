"""Application configuration for LeakTrace."""

from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path

from src import __version__

PROTOCOL_VERSION = "LeakTrace-MVP-v1"
SERVICE_NAME = "LeakTrace"
SERVICE_VERSION = __version__
DEFAULT_LEDGER_NODE_IDS = ("node-1", "node-2", "node-3")
MAX_PDF_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB cap for synthetic MVP PDFs


@dataclass(frozen=True)
class Settings:
    """Resolved filesystem paths and runtime configuration."""

    project_root: Path
    runtime_dir: Path
    data_dir: Path
    results_dir: Path
    frontend_dir: Path
    db_path: Path
    keys_dir: Path
    packages_dir: Path
    marked_dir: Path
    ledger_dir: Path
    reports_dir: Path
    benchmarks_dir: Path
    service_name: str = SERVICE_NAME
    service_version: str = SERVICE_VERSION
    protocol_version: str = PROTOCOL_VERSION
    host: str = "127.0.0.1"
    port: int = 8000
    ledger_mode: str = "local"
    ledger_node_urls: tuple[str, ...] = ()
    quorum_threshold: int = 2
    max_pdf_bytes: int = MAX_PDF_UPLOAD_BYTES

    def ensure_directories(self) -> None:
        """Create required runtime directories safely."""
        for directory in (
            self.runtime_dir,
            self.data_dir,
            self.results_dir,
            self.keys_dir,
            self.keys_dir / "recipients",
            self.keys_dir / "ledger",
            self.keys_dir / "trusted_public",
            self.packages_dir,
            self.marked_dir,
            self.ledger_dir,
            self.reports_dir,
            self.benchmarks_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def _resolve_project_root() -> Path:
    env_root = os.getenv("LEAKTRACE_ROOT_DIR")
    if env_root:
        return Path(env_root).resolve()
    return Path(__file__).resolve().parents[2]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load and cache runtime settings from environment variables."""
    root = _resolve_project_root()
    runtime_dir = Path(os.getenv("LEAKTRACE_RUNTIME_DIR", root / "runtime")).resolve()
    data_dir = Path(os.getenv("LEAKTRACE_DATA_DIR", root / "data")).resolve()
    results_dir = Path(os.getenv("LEAKTRACE_RESULTS_DIR", root / "results")).resolve()
    frontend_dir = Path(os.getenv("LEAKTRACE_FRONTEND_DIR", root / "frontend")).resolve()
    db_path = Path(os.getenv("LEAKTRACE_DB_PATH", runtime_dir / "leaktrace.db")).resolve()

    raw_urls = os.getenv("LEAKTRACE_LEDGER_NODE_URLS", "").strip()
    node_urls = tuple(u.strip().rstrip("/") for u in raw_urls.split(",") if u.strip())
    import re
    if any(not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}", u) for u in node_urls):
        raise ValueError("Ledger URLs must use localhost or 127.0.0.1 with a local port.")
    ledger_mode = os.getenv("LEAKTRACE_LEDGER_MODE", "http" if node_urls else "local").strip().lower()

    return Settings(
        project_root=root,
        runtime_dir=runtime_dir,
        data_dir=data_dir,
        results_dir=results_dir,
        frontend_dir=frontend_dir,
        db_path=db_path,
        keys_dir=runtime_dir / "keys",
        packages_dir=runtime_dir / "packages",
        marked_dir=runtime_dir / "marked",
        ledger_dir=runtime_dir / "ledger",
        reports_dir=runtime_dir / "reports",
        benchmarks_dir=results_dir / "benchmarks",
        host=os.getenv("LEAKTRACE_HOST", "127.0.0.1"),
        port=int(os.getenv("LEAKTRACE_PORT", "8000")),
        ledger_mode=ledger_mode,
        ledger_node_urls=node_urls,
    )


def clear_settings_cache() -> None:
    """Reset cached settings (primarily used in isolated tests)."""
    get_settings.cache_clear()
