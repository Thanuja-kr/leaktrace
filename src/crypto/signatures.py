"""Deterministic serialization and domain-separated ML-DSA-65 signing helpers."""

import base64
import json
from typing import Any

from src.crypto.pqc import dsa_sign, dsa_verify

RECEIPT_DOMAIN = b"LeakTrace:Receipt:v1|"
LEDGER_ENTRY_DOMAIN = b"LeakTrace:LedgerEntry:v1|"
CHECKPOINT_DOMAIN = b"LeakTrace:Checkpoint:v1|"


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically to UTF-8 canonical JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_domain_payload(secret_key: bytes, domain: bytes, payload: dict[str, Any]) -> str:
    """Sign a canonicalized dictionary payload under a domain prefix and return base64 signature."""
    message = domain + canonical_json_bytes(payload)
    signature = dsa_sign(secret_key, message)
    return base64.b64encode(signature).decode("ascii")


def verify_domain_payload(
    public_key: bytes,
    domain: bytes,
    payload: dict[str, Any],
    signature_b64: str,
) -> bool:
    """Verify a base64 ML-DSA-65 signature over a domain-prefixed canonical JSON payload."""
    try:
        signature = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except Exception as exc:
        from src.services.errors import CryptoError

        raise CryptoError("Invalid base64 signature encoding.") from exc
    message = domain + canonical_json_bytes(payload)
    return dsa_verify(public_key, message, signature)
