"""Standalone FastAPI microservice wrapper for an individual Docker Ledger Node."""

import base64
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

from src.crypto.key_manager import LocalKeyStore
from src.ledger.node import LedgerNode
from src.services.errors import CryptoError, register_exception_handlers


class CommitRequest(BaseModel):
    receipt: dict[str, Any]
    recipient_signature_b64: str
    recipient_public_key_b64: str
    expected_recipient_key_id: str | None = None


class AvailabilityRequest(BaseModel):
    available: bool


def create_node_app() -> FastAPI:
    node_id = os.getenv("LEAKTRACE_NODE_ID", "node-1")
    keys_dir = Path(os.getenv("LEAKTRACE_KEYS_DIR", "/app/runtime/keys")).resolve()
    ledger_dir = Path(os.getenv("LEAKTRACE_LEDGER_DIR", "/app/runtime/ledger")).resolve()
    key_store = LocalKeyStore(keys_dir)
    pk, sk, key_id = key_store.get_or_create_ledger_node_keypair(node_id)
    node = LedgerNode(
        node_id=node_id,
        db_path=ledger_dir / f"{node_id}.db",
        public_key=pk,
        secret_key=sk,
        key_id=key_id,
    )

    app = FastAPI(title=f"LeakTrace Ledger {node_id}", version="0.1.0")
    register_exception_handlers(app)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "node_id": node_id}

    @app.get("/status")
    def status() -> dict[str, Any]:
        return node.get_status()

    @app.post("/availability")
    def set_availability(req: AvailabilityRequest) -> dict[str, Any]:
        node.set_available(req.available)
        return node.get_status()

    @app.get("/entries")
    def entries() -> dict[str, Any]:
        return {"node_id": node_id, "entries": node.storage.fetch_all_entries()}

    @app.get("/proofs/{session_id}")
    def proof(session_id: str) -> dict[str, Any]:
        return node.get_inclusion_proof(session_id)

    @app.post("/commit")
    def commit(req: CommitRequest) -> dict[str, Any]:
        try:
            pk_bytes = base64.b64decode(req.recipient_public_key_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise CryptoError("Invalid base64 recipient public key encoding.") from exc
        return node.commit_receipt(
            receipt=req.receipt,
            recipient_signature_b64=req.recipient_signature_b64,
            recipient_public_key=pk_bytes,
            expected_recipient_key_id=req.expected_recipient_key_id,
        )

    return app


app = create_node_app()
