"""Canonical ledger checkpoint construction and ML-DSA-65 checkpoint signing."""

import hashlib
from typing import Any

from src.crypto.signatures import (
    CHECKPOINT_DOMAIN,
    canonical_json_bytes,
    sign_domain_payload,
    verify_domain_payload,
)
from src.services.config import PROTOCOL_VERSION
from src.services.errors import LedgerTamperError


def build_checkpoint_payload(
    seq_height: int,
    entry_count: int,
    merkle_root: str,
    latest_entry_hash: str,
    protocol_version: str = PROTOCOL_VERSION,
) -> dict[str, Any]:
    """Build deterministic shared checkpoint payload signed identically by approving nodes."""
    return {
        "entry_count": int(entry_count),
        "latest_entry_hash": latest_entry_hash,
        "merkle_root": merkle_root,
        "protocol_version": protocol_version,
        "seq_height": int(seq_height),
    }


def checkpoint_digest_hex(checkpoint: dict[str, Any]) -> str:
    """Compute SHA-256 digest of a canonical checkpoint payload."""
    required = ("entry_count", "latest_entry_hash", "merkle_root", "protocol_version", "seq_height")
    for field in required:
        if field not in checkpoint:
            raise LedgerTamperError(f"Checkpoint missing required field '{field}'.")
    return hashlib.sha256(canonical_json_bytes(checkpoint)).hexdigest()


def sign_checkpoint(checkpoint: dict[str, Any], node_secret_key: bytes) -> str:
    """Sign canonical checkpoint payload using a ledger node's ML-DSA-65 secret key."""
    return sign_domain_payload(node_secret_key, CHECKPOINT_DOMAIN, checkpoint)


def verify_checkpoint_signature(
    checkpoint: dict[str, Any],
    signature_b64: str,
    node_public_key: bytes,
) -> bool:
    """Verify a ledger node's ML-DSA-65 signature over a canonical checkpoint."""
    try:
        return verify_domain_payload(
            public_key=node_public_key,
            domain=CHECKPOINT_DOMAIN,
            payload=checkpoint,
            signature_b64=signature_b64,
        )
    except Exception as exc:
        raise LedgerTamperError("Invalid ledger node checkpoint signature.") from exc
