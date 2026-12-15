"""Standalone offline CLI verifier for LeakTrace forensic evidence bundles."""

import json
from pathlib import Path
from typing import Optional

import typer

from src.crypto.key_manager import LocalKeyStore
from src.services.config import get_settings
from src.services.errors import EvidenceError
from src.services.evidence import verify_using_local_trust_store

cli_app = typer.Typer(help="LeakTrace standalone offline evidence verifier CLI.")


@cli_app.command("verify")
def verify_command(
    evidence_path: Path = typer.Argument(..., exists=True, help="Path to evidence JSON file."),
    pdf_path: Optional[Path] = typer.Option(None, "--pdf", exists=True, help="Optional analyzed PDF file."),
    keys_dir: Optional[Path] = typer.Option(None, "--keys-dir", help="Trusted keys directory."),
) -> None:
    """Verify an exported LeakTrace evidence bundle against trusted offline public keys."""
    settings = get_settings()
    key_store = LocalKeyStore(keys_dir or settings.keys_dir)
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        pdf_bytes = pdf_path.read_bytes() if pdf_path else None
        result = verify_using_local_trust_store(
            evidence_package=evidence,
            key_store=key_store,
            analyzed_pdf_bytes=pdf_bytes,
            quorum_threshold=settings.quorum_threshold,
        )
    except (json.JSONDecodeError, UnicodeDecodeError, EvidenceError) as exc:
        typer.echo(json.dumps({"final_status": "REJECTED", "evidence_record_valid": False, "reason": str(exc)}, indent=2))
        raise typer.Exit(code=1) from exc

    typer.echo(json.dumps(result, indent=2))
    if not result["evidence_record_valid"] or (pdf_bytes is not None and not result["analyzed_file_verified"]):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    cli_app()
