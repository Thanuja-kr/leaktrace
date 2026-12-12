"""Authenticated AES-256-GCM document encryption envelope (Phase 2)."""

from dataclasses import dataclass
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.services.config import PROTOCOL_VERSION
from src.services.errors import CryptoError

CEK_SIZE_BYTES = 32  # 256-bit content encryption key
NONCE_SIZE_BYTES = 12  # 96-bit AES-GCM nonce
GCM_TAG_MIN_BYTES = 16


@dataclass(frozen=True)
class EncryptedDocument:
    """Result of encrypting a document once with AES-256-GCM."""

    document_id: str
    protocol_version: str
    plaintext_sha256: str
    ciphertext_sha256: str
    nonce: bytes
    ciphertext: bytes
    aad: bytes


def sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoError("Input data for hashing must be bytes.")
    return hashlib.sha256(bytes(data)).hexdigest()


def generate_content_key() -> bytes:
    """Generate a cryptographically random 256-bit AES content encryption key."""
    return os.urandom(CEK_SIZE_BYTES)


def generate_nonce() -> bytes:
    """Generate a fresh cryptographically random 96-bit AES-GCM nonce."""
    return os.urandom(NONCE_SIZE_BYTES)


def build_document_aad(
    document_id: str,
    protocol_version: str = PROTOCOL_VERSION,
    plaintext_sha256: str | None = None,
) -> bytes:
    """Build deterministic associated authenticated data binding document and protocol."""
    if not document_id or not document_id.strip():
        raise CryptoError("document_id is required for AAD binding.")
    if not protocol_version or not protocol_version.strip():
        raise CryptoError("protocol_version is required for AAD binding.")
    payload: dict[str, str] = {
        "document_id": document_id,
        "protocol_version": protocol_version,
    }
    if plaintext_sha256 is not None:
        payload["plaintext_sha256"] = plaintext_sha256
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _validate_cek_and_nonce(cek: bytes, nonce: bytes) -> None:
    if not isinstance(cek, (bytes, bytearray)) or len(cek) != CEK_SIZE_BYTES:
        raise CryptoError(f"Content encryption key must be exactly {CEK_SIZE_BYTES} bytes.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE_BYTES:
        raise CryptoError(f"AES-GCM nonce must be exactly {NONCE_SIZE_BYTES} bytes.")


def encrypt_document(
    plaintext: bytes,
    document_id: str,
    cek: bytes | None = None,
    protocol_version: str = PROTOCOL_VERSION,
) -> tuple[EncryptedDocument, bytes]:
    """Encrypt raw document bytes once with AES-256-GCM and return (envelope, cek)."""
    if not isinstance(plaintext, (bytes, bytearray)) or len(plaintext) == 0:
        raise CryptoError("Plaintext document bytes must be non-empty.")

    plaintext_bytes = bytes(plaintext)
    key = bytes(cek) if cek is not None else generate_content_key()
    nonce = generate_nonce()
    _validate_cek_and_nonce(key, nonce)

    plaintext_hash = sha256_hex(plaintext_bytes)
    aad = build_document_aad(
        document_id=document_id,
        protocol_version=protocol_version,
        plaintext_sha256=plaintext_hash,
    )

    try:
        ciphertext = AESGCM(key).encrypt(nonce, plaintext_bytes, aad)
    except Exception as exc:
        raise CryptoError("Failed to encrypt document payload.") from exc

    envelope = EncryptedDocument(
        document_id=document_id,
        protocol_version=protocol_version,
        plaintext_sha256=plaintext_hash,
        ciphertext_sha256=sha256_hex(ciphertext),
        nonce=nonce,
        ciphertext=ciphertext,
        aad=aad,
    )
    return envelope, key


def decrypt_document(
    ciphertext: bytes,
    nonce: bytes,
    cek: bytes,
    aad: bytes,
    expected_plaintext_sha256: str | None = None,
) -> bytes:
    """Decrypt AES-256-GCM document bytes and verify integrity."""
    _validate_cek_and_nonce(cek, nonce)
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) <= GCM_TAG_MIN_BYTES:
        raise CryptoError("Malformed ciphertext payload.")
    if not isinstance(aad, (bytes, bytearray)) or len(aad) == 0:
        raise CryptoError("Associated authenticated data must be non-empty bytes.")

    try:
        plaintext = AESGCM(bytes(cek)).decrypt(bytes(nonce), bytes(ciphertext), bytes(aad))
    except InvalidTag as exc:
        raise CryptoError("AES-GCM authentication failed: invalid key, ciphertext, or AAD.") from exc
    except Exception as exc:
        raise CryptoError("Malformed encrypted envelope.") from exc

    if expected_plaintext_sha256 is not None:
        actual_hash = sha256_hex(plaintext)
        if actual_hash != expected_plaintext_sha256:
            raise CryptoError("Decrypted document hash mismatch.")

    return plaintext
