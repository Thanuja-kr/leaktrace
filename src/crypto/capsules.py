"""Post-quantum key capsules binding ML-KEM-768 shared secrets, HKDF-SHA256, and AES-GCM CEK wrapping."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.crypto.envelope import CEK_SIZE_BYTES, NONCE_SIZE_BYTES, generate_nonce
from src.crypto.pqc import ML_KEM_ALGORITHM, kem_decapsulate, kem_encapsulate
from src.services.config import PROTOCOL_VERSION
from src.services.errors import CryptoError


@dataclass(frozen=True)
class KeyCapsule:
    """Recipient- and document-bound encrypted key capsule."""

    document_id: str
    recipient_id: str
    kem_key_id: str
    protocol_version: str
    kem_algorithm: str
    kem_ciphertext: bytes
    wrap_nonce: bytes
    wrapped_cek: bytes
    aad: bytes
    expires_at: str | None = None


def derive_kek(
    shared_secret: bytes,
    recipient_id: str,
    document_id: str,
    protocol_version: str = PROTOCOL_VERSION,
) -> bytes:
    """Derive a 256-bit key-encryption key using HKDF-SHA256 with strict domain separation."""
    if not isinstance(shared_secret, (bytes, bytearray)) or len(shared_secret) != 32:
        raise CryptoError("ML-KEM shared secret must be 32 bytes.")
    if not recipient_id or not document_id or not protocol_version:
        raise CryptoError("Recipient, document, and protocol version are required for KEK derivation.")

    salt = hashlib.sha256(
        f"LeakTrace:KEK-Salt:v1|{protocol_version}|{document_id}".encode("utf-8")
    ).digest()
    info = f"LeakTrace:KEK-Info:v1|{protocol_version}|{ML_KEM_ALGORITHM}|{recipient_id}|{document_id}".encode(
        "utf-8"
    )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=CEK_SIZE_BYTES,
        salt=salt,
        info=info,
    )
    return hkdf.derive(bytes(shared_secret))


def build_capsule_aad(
    document_id: str,
    recipient_id: str,
    kem_key_id: str,
    protocol_version: str = PROTOCOL_VERSION,
    expires_at: str | None = None,
) -> bytes:
    """Build deterministic AAD binding capsule wrapping to recipient, document, key ID, and protocol."""
    payload = {
        "document_id": document_id,
        "kem_algorithm": ML_KEM_ALGORITHM,
        "kem_key_id": kem_key_id,
        "protocol_version": protocol_version,
        "recipient_id": recipient_id,
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _parse_utc_timestamp(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise CryptoError("Invalid key capsule expiration timestamp.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_key_capsule(
    cek: bytes,
    recipient_kem_public_key: bytes,
    recipient_id: str,
    document_id: str,
    kem_key_id: str,
    protocol_version: str = PROTOCOL_VERSION,
    expires_at: str | None = None,
) -> KeyCapsule:
    """Encapsulate a shared secret via ML-KEM-768 and wrap the document CEK."""
    if not isinstance(cek, (bytes, bytearray)) or len(cek) != CEK_SIZE_BYTES:
        raise CryptoError(f"CEK must be {CEK_SIZE_BYTES} bytes.")
    if expires_at is not None:
        _parse_utc_timestamp(expires_at)

    kem_ciphertext, shared_secret = kem_encapsulate(recipient_kem_public_key)
    kek = derive_kek(
        shared_secret=shared_secret,
        recipient_id=recipient_id,
        document_id=document_id,
        protocol_version=protocol_version,
    )
    wrap_nonce = generate_nonce()
    aad = build_capsule_aad(
        document_id=document_id,
        recipient_id=recipient_id,
        kem_key_id=kem_key_id,
        protocol_version=protocol_version,
        expires_at=expires_at,
    )
    wrapped_cek = AESGCM(kek).encrypt(wrap_nonce, bytes(cek), aad)

    return KeyCapsule(
        document_id=document_id,
        recipient_id=recipient_id,
        kem_key_id=kem_key_id,
        protocol_version=protocol_version,
        kem_algorithm=ML_KEM_ALGORITHM,
        kem_ciphertext=kem_ciphertext,
        wrap_nonce=wrap_nonce,
        wrapped_cek=wrapped_cek,
        aad=aad,
        expires_at=expires_at,
    )


def unwrap_key_capsule(
    capsule: KeyCapsule,
    recipient_kem_secret_key: bytes,
    expected_recipient_id: str,
    expected_document_id: str,
    expected_protocol_version: str = PROTOCOL_VERSION,
    expected_kem_key_id: str | None = None,
    now_utc: datetime | None = None,
) -> bytes:
    """Decapsulate ML-KEM-768 shared secret, derive KEK, and unwrap the document CEK."""
    if capsule.recipient_id != expected_recipient_id:
        raise CryptoError("Key capsule recipient binding mismatch.")
    if capsule.document_id != expected_document_id:
        raise CryptoError("Key capsule document binding mismatch.")
    if capsule.protocol_version != expected_protocol_version:
        raise CryptoError("Key capsule protocol version mismatch.")
    if capsule.kem_algorithm != ML_KEM_ALGORITHM:
        raise CryptoError("Key capsule KEM algorithm mismatch.")
    if expected_kem_key_id is not None and capsule.kem_key_id != expected_kem_key_id:
        raise CryptoError("Key capsule KEM key identifier mismatch.")
    if len(capsule.wrap_nonce) != NONCE_SIZE_BYTES:
        raise CryptoError("Malformed key capsule nonce.")
    if capsule.expires_at is not None:
        exp_dt = _parse_utc_timestamp(capsule.expires_at)
        current_dt = now_utc or datetime.now(timezone.utc)
        if current_dt.tzinfo is None:
            current_dt = current_dt.replace(tzinfo=timezone.utc)
        if current_dt >= exp_dt:
            raise CryptoError("Key capsule has expired.")

    expected_aad = build_capsule_aad(
        document_id=expected_document_id,
        recipient_id=expected_recipient_id,
        kem_key_id=capsule.kem_key_id,
        protocol_version=expected_protocol_version,
        expires_at=capsule.expires_at,
    )
    if capsule.aad != expected_aad:
        raise CryptoError("Key capsule AAD mismatch.")

    shared_secret = kem_decapsulate(recipient_kem_secret_key, capsule.kem_ciphertext)
    kek = derive_kek(
        shared_secret=shared_secret,
        recipient_id=expected_recipient_id,
        document_id=expected_document_id,
        protocol_version=expected_protocol_version,
    )
    try:
        return AESGCM(kek).decrypt(capsule.wrap_nonce, capsule.wrapped_cek, expected_aad)
    except InvalidTag as exc:
        raise CryptoError(
            "Failed to unwrap content encryption key: wrong recipient key or tampered capsule."
        ) from exc
    except Exception as exc:
        raise CryptoError("Malformed wrapped key capsule.") from exc
