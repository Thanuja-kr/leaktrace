"""Fingerprint binary decoding and commitment binding verification (Phase 7)."""

from dataclasses import dataclass

from src.fingerprint.generator import (
    BINDING_TAG_BYTES,
    FINGERPRINT_ID_BYTES,
    FINGERPRINT_MAGIC,
    FINGERPRINT_SCHEMA_VERSION,
    PAYLOAD_SIZE_BYTES,
    compute_binding_tag,
    compute_fingerprint_commitment,
    compute_integrity_tag,
)
from src.services.errors import WatermarkError


@dataclass(frozen=True)
class DecodedFingerprint:
    """Decoded binary session fingerprint components."""

    version: int
    fingerprint_id: str
    fingerprint_id_bytes: bytes
    binding_tag_hex: str
    payload: bytes
    payload_hex: str


def decode_fingerprint_payload(payload: bytes) -> DecodedFingerprint:
    """Parse and integrity-check a 16-byte recovered fingerprint payload."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != PAYLOAD_SIZE_BYTES:
        raise WatermarkError(
            f"Fingerprint payload must be exactly {PAYLOAD_SIZE_BYTES} bytes."
        )
    raw = bytes(payload)
    magic = raw[0]
    version = raw[1]
    if magic != FINGERPRINT_MAGIC or version != FINGERPRINT_SCHEMA_VERSION:
        raise WatermarkError("Invalid fingerprint header magic or schema version.")

    prefix = raw[: 2 + FINGERPRINT_ID_BYTES + BINDING_TAG_BYTES]
    expected_check = compute_integrity_tag(prefix)
    actual_check = raw[2 + FINGERPRINT_ID_BYTES + BINDING_TAG_BYTES :]
    if expected_check != actual_check:
        raise WatermarkError("Fingerprint payload integrity tag mismatch.")

    fp_id_bytes = raw[2 : 2 + FINGERPRINT_ID_BYTES]
    binding_tag = raw[2 + FINGERPRINT_ID_BYTES : 2 + FINGERPRINT_ID_BYTES + BINDING_TAG_BYTES]
    return DecodedFingerprint(
        version=version,
        fingerprint_id=fp_id_bytes.hex(),
        fingerprint_id_bytes=fp_id_bytes,
        binding_tag_hex=binding_tag.hex(),
        payload=raw,
        payload_hex=raw.hex(),
    )


def verify_fingerprint_binding(
    decoded: DecodedFingerprint,
    document_id: str,
    session_id: str,
    expected_commitment: str,
) -> bool:
    """Verify decoded payload matches both document/session binding tag and committed receipt hash."""
    expected_tag = compute_binding_tag(document_id, session_id, decoded.fingerprint_id_bytes)
    if expected_tag.hex() != decoded.binding_tag_hex:
        return False
    computed_commitment = compute_fingerprint_commitment(
        payload=decoded.payload,
        document_id=document_id,
        session_id=session_id,
    )
    return computed_commitment == expected_commitment
