"""Session fingerprint generation and versioned commitment calculation (Phase 7).

MVP Baseline vs. Future Collusion Resistance:
This MVP generates cryptographically random, unique per-session fingerprints
bound to (document_id, session_id). Repeated decryptions of the same document
produce distinct fingerprints.

IMPORTANT: Random per-session fingerprints provide individual session attribution
but are NOT Tardos collusion-resistant codes and do not claim proven mathematical
coalition collusion resistance. A documented extension plan for Tardos codes
is maintained in docs/ieee_research_extensions.md.
"""

from dataclasses import dataclass
import hashlib
import secrets

FINGERPRINT_MAGIC = 0x4C  # 'L'
FINGERPRINT_SCHEMA_VERSION = 0x01
FINGERPRINT_ID_BYTES = 8
BINDING_TAG_BYTES = 4
INTEGRITY_TAG_BYTES = 2
PAYLOAD_SIZE_BYTES = 1 + 1 + FINGERPRINT_ID_BYTES + BINDING_TAG_BYTES + INTEGRITY_TAG_BYTES  # 16 bytes
COMMITMENT_PREFIX = "fp1:"


@dataclass(frozen=True)
class SessionFingerprint:
    """Unique per-session fingerprint payload and cryptographic commitment."""

    fingerprint_id: str
    document_id: str
    session_id: str
    payload: bytes
    payload_hex: str
    commitment_hex: str


def compute_binding_tag(document_id: str, session_id: str, fingerprint_id_bytes: bytes) -> bytes:
    """Compute 4-byte SHA-256 binding tag linking fingerprint to document and session."""
    material = (
        b"LeakTrace:FPBind:v1|"
        + document_id.encode("utf-8")
        + b"|"
        + session_id.encode("utf-8")
        + b"|"
        + fingerprint_id_bytes
    )
    return hashlib.sha256(material).digest()[:BINDING_TAG_BYTES]


def compute_integrity_tag(prefix_14_bytes: bytes) -> bytes:
    """Compute 2-byte integrity tag over the first 14 payload bytes."""
    return hashlib.sha256(b"LeakTrace:FPCheck:v1|" + prefix_14_bytes).digest()[:INTEGRITY_TAG_BYTES]


def compute_fingerprint_commitment(
    payload: bytes,
    document_id: str,
    session_id: str,
) -> str:
    """Compute versioned SHA-256 commitment over payload, document_id, and session_id."""
    material = (
        b"LeakTrace:FPCommit:v1|"
        + payload
        + b"|"
        + document_id.encode("utf-8")
        + b"|"
        + session_id.encode("utf-8")
    )
    return f"{COMMITMENT_PREFIX}{hashlib.sha256(material).hexdigest()}"


def generate_session_fingerprint(document_id: str, session_id: str) -> SessionFingerprint:
    """Generate a unique cryptographically random 16-byte session fingerprint and commitment."""
    if not document_id or not session_id:
        raise ValueError("document_id and session_id are required.")

    fp_id_bytes = secrets.token_bytes(FINGERPRINT_ID_BYTES)
    binding_tag = compute_binding_tag(document_id, session_id, fp_id_bytes)
    prefix = bytes([FINGERPRINT_MAGIC, FINGERPRINT_SCHEMA_VERSION]) + fp_id_bytes + binding_tag
    integrity_tag = compute_integrity_tag(prefix)
    payload = prefix + integrity_tag
    assert len(payload) == PAYLOAD_SIZE_BYTES

    commitment_hex = compute_fingerprint_commitment(payload, document_id, session_id)
    return SessionFingerprint(
        fingerprint_id=fp_id_bytes.hex(),
        document_id=document_id,
        session_id=session_id,
        payload=payload,
        payload_hex=payload.hex(),
        commitment_hex=commitment_hex,
    )
