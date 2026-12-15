"""Post-quantum cryptographic primitives: ML-KEM-768 (FIPS 203) & ML-DSA-65 (FIPS 204)."""

from dataclasses import dataclass
import hashlib

from pqcrypto import InvalidSignatureError
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

from src.services.errors import CryptoError

ML_KEM_ALGORITHM = "ML-KEM-768"
ML_DSA_ALGORITHM = "ML-DSA-65"


@dataclass(frozen=True)
class KEMKeyPair:
    """ML-KEM-768 encapsulation/decapsulation key pair."""

    public_key: bytes
    secret_key: bytes
    key_id: str
    algorithm: str = ML_KEM_ALGORITHM


@dataclass(frozen=True)
class DSAKeyPair:
    """ML-DSA-65 signing/verification key pair."""

    public_key: bytes
    secret_key: bytes
    key_id: str
    algorithm: str = ML_DSA_ALGORITHM


def compute_key_id(public_key: bytes, prefix: str = "pk") -> str:
    """Compute a stable public key identifier from SHA-256 of the raw public key."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) == 0:
        raise CryptoError("Public key bytes must be non-empty.")
    digest = hashlib.sha256(bytes(public_key)).hexdigest()[:24]
    return f"{prefix}-{digest}"


def generate_kem_keypair() -> KEMKeyPair:
    """Generate a runtime ML-KEM-768 key pair."""
    pk, sk = ml_kem_768.keygen()
    return KEMKeyPair(
        public_key=bytes(pk),
        secret_key=bytes(sk),
        key_id=compute_key_id(bytes(pk), prefix="kem"),
    )


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a fresh 32-byte shared secret to an ML-KEM-768 public key."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != ml_kem_768.PUBLIC_KEY_SIZE:
        raise CryptoError(
            f"ML-KEM-768 public key must be {ml_kem_768.PUBLIC_KEY_SIZE} bytes."
        )
    try:
        ciphertext, shared_secret = ml_kem_768.encaps(bytes(public_key))
        return bytes(ciphertext), bytes(shared_secret)
    except Exception as exc:
        raise CryptoError("ML-KEM-768 encapsulation failed.") from exc


def kem_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate an ML-KEM-768 ciphertext using the recipient secret key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != ml_kem_768.SECRET_KEY_SIZE:
        raise CryptoError(
            f"ML-KEM-768 secret key must be {ml_kem_768.SECRET_KEY_SIZE} bytes."
        )
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != ml_kem_768.CIPHERTEXT_SIZE:
        raise CryptoError(
            f"ML-KEM-768 ciphertext must be {ml_kem_768.CIPHERTEXT_SIZE} bytes."
        )
    try:
        return bytes(ml_kem_768.decaps(bytes(secret_key), bytes(ciphertext)))
    except Exception as exc:
        raise CryptoError("ML-KEM-768 decapsulation failed.") from exc


def generate_dsa_keypair() -> DSAKeyPair:
    """Generate a runtime ML-DSA-65 signing key pair."""
    pk, sk = ml_dsa_65.keygen()
    return DSAKeyPair(
        public_key=bytes(pk),
        secret_key=bytes(sk),
        key_id=compute_key_id(bytes(pk), prefix="dsa"),
    )


def dsa_sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign a message with an ML-DSA-65 secret key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != ml_dsa_65.SECRET_KEY_SIZE:
        raise CryptoError(
            f"ML-DSA-65 secret key must be {ml_dsa_65.SECRET_KEY_SIZE} bytes."
        )
    if not isinstance(message, (bytes, bytearray)):
        raise CryptoError("Message to sign must be bytes.")
    try:
        return bytes(ml_dsa_65.sign(bytes(secret_key), bytes(message)))
    except Exception as exc:
        raise CryptoError("ML-DSA-65 signing failed.") from exc


def dsa_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA-65 signature; raise CryptoError if invalid."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != ml_dsa_65.PUBLIC_KEY_SIZE:
        raise CryptoError(
            f"ML-DSA-65 public key must be {ml_dsa_65.PUBLIC_KEY_SIZE} bytes."
        )
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != ml_dsa_65.SIGNATURE_SIZE:
        raise CryptoError(
            f"ML-DSA-65 signature must be {ml_dsa_65.SIGNATURE_SIZE} bytes."
        )
    if not isinstance(message, (bytes, bytearray)):
        raise CryptoError("Signed message must be bytes.")
    try:
        verified = ml_dsa_65.verify(bytes(public_key), bytes(message), bytes(signature))
        if verified is False:
            raise CryptoError("ML-DSA-65 signature verification failed.")
        return True
    except CryptoError:
        raise
    except (InvalidSignatureError, ValueError) as exc:
        raise CryptoError("ML-DSA-65 signature verification failed.") from exc
    except Exception as exc:
        raise CryptoError("ML-DSA-65 signature verification failed.") from exc
