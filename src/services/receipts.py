"""Canonical decryption receipt construction and ML-DSA-65 verification (Phase 5)."""

import base64
from datetime import datetime, timezone
from typing import Any

from src.crypto.envelope import sha256_hex
from src.crypto.signatures import (
    RECEIPT_DOMAIN,
    canonical_json_bytes,
    sign_domain_payload,
    verify_domain_payload,
)
from src.services.config import PROTOCOL_VERSION
from src.services.errors import CryptoError, ValidationError

REQUIRED_RECEIPT_FIELDS = (
    "document_id",
    "document_hash",
    "recipient_id",
    "recipient_public_key_id",
    "session_id",
    "fingerprint_commitment",
    "timestamp_utc",
    "protocol_version",
)


def build_canonical_receipt(
    document_id: str,
    document_hash: str,
    recipient_id: str,
    recipient_public_key_id: str,
    session_id: str,
    fingerprint_commitment: str,
    timestamp_utc: str | None = None,
    protocol_version: str = PROTOCOL_VERSION,
) -> dict[str, str]:
    """Build a deterministic canonical receipt payload."""
    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
    receipt = {
        "document_id": document_id,
        "document_hash": document_hash,
        "recipient_id": recipient_id,
        "recipient_public_key_id": recipient_public_key_id,
        "session_id": session_id,
        "fingerprint_commitment": fingerprint_commitment,
        "timestamp_utc": ts,
        "protocol_version": protocol_version,
    }
    validate_receipt_structure(receipt)
    return receipt


def validate_receipt_structure(receipt: dict[str, Any]) -> None:
    """Validate that all mandatory receipt fields are present and non-empty strings."""
    if not isinstance(receipt, dict):
        raise ValidationError("Receipt must be a JSON object.")
    for field in REQUIRED_RECEIPT_FIELDS:
        val = receipt.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(f"Receipt missing required field '{field}'.")
    if set(receipt.keys()) != set(REQUIRED_RECEIPT_FIELDS):
        raise ValidationError("Receipt contains unexpected or missing schema fields.")


def receipt_digest_hex(receipt: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of canonical serialized receipt bytes."""
    validate_receipt_structure(receipt)
    return sha256_hex(canonical_json_bytes(receipt))


def sign_receipt(receipt: dict[str, Any], recipient_dsa_secret_key: bytes) -> str:
    """Sign canonical receipt using recipient ML-DSA-65 private key."""
    validate_receipt_structure(receipt)
    return sign_domain_payload(recipient_dsa_secret_key, RECEIPT_DOMAIN, receipt)


def verify_receipt_signature(
    receipt: dict[str, Any],
    signature_b64: str,
    recipient_dsa_public_key: bytes,
    expected_key_id: str | None = None,
) -> bool:
    """Verify ML-DSA-65 signature and optional public key ID binding on a receipt."""
    validate_receipt_structure(receipt)
    if expected_key_id is not None and receipt["recipient_public_key_id"] != expected_key_id:
        raise CryptoError("Receipt public key identifier does not match recipient key ID.")
    return verify_domain_payload(
        public_key=recipient_dsa_public_key,
        domain=RECEIPT_DOMAIN,
        payload=receipt,
        signature_b64=signature_b64,
    )


def decode_public_key_b64(public_key_b64: str) -> bytes:
    """Decode base64 public key safely."""
    try:
        return base64.b64decode(public_key_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise CryptoError("Invalid base64 public key encoding.") from exc
