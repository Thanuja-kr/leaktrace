"""Isolated Recipient Client handling local private key signing, decapsulation, and watermarking."""

from dataclasses import dataclass
import time
from typing import Any

from src.crypto.capsules import KeyCapsule, unwrap_key_capsule
from src.crypto.envelope import decrypt_document
from src.crypto.key_manager import LocalKeyStore
from src.fingerprint.generator import (
    SessionFingerprint,
    compute_fingerprint_commitment,
    generate_session_fingerprint,
)
from src.services.config import PROTOCOL_VERSION
from src.services.errors import CryptoError
from src.services.receipts import build_canonical_receipt, sign_receipt
from src.watermark.pdf_pipeline import WatermarkEmbedResult, embed_watermark_into_pdf


@dataclass(frozen=True)
class SignedReceiptBundle:
    """Output from recipient client signing a decryption receipt."""

    fingerprint: SessionFingerprint
    receipt: dict[str, Any]
    signature_b64: str


@dataclass(frozen=True)
class DecryptedMarkedOutput:
    """Result of local recipient client decapsulation, decryption, and watermark embedding."""

    marked_pdf_bytes: bytes
    embed_result: WatermarkEmbedResult
    decryption_latency_ms: float


class RecipientClient:
    """Local recipient-side component keeping private keys separate from the authority backend."""

    def __init__(self, key_store: LocalKeyStore) -> None:
        self.key_store = key_store

    def prepare_and_sign_receipt(
        self,
        document_id: str,
        document_hash: str,
        recipient_id: str,
        recipient_dsa_key_id: str,
        session_id: str,
        fingerprint: SessionFingerprint | None = None,
    ) -> SignedReceiptBundle:
        """Generate session fingerprint commitment and sign canonical receipt using local ML-DSA-65 key."""
        fp = fingerprint or generate_session_fingerprint(document_id=document_id, session_id=session_id)
        receipt = build_canonical_receipt(
            document_id=document_id,
            document_hash=document_hash,
            recipient_id=recipient_id,
            recipient_public_key_id=recipient_dsa_key_id,
            session_id=session_id,
            fingerprint_commitment=fp.commitment_hex,
            protocol_version=PROTOCOL_VERSION,
        )
        dsa_sk = self.key_store.load_recipient_dsa_secret_key(recipient_id)
        signature_b64 = sign_receipt(receipt, dsa_sk)
        return SignedReceiptBundle(
            fingerprint=fp,
            receipt=receipt,
            signature_b64=signature_b64,
        )

    def decapsulate_decrypt_and_watermark(
        self,
        recipient_id: str,
        document_id: str,
        session_id: str,
        capsule: KeyCapsule,
        ciphertext: bytes,
        nonce: bytes,
        aad: bytes,
        expected_plaintext_sha256: str,
        fingerprint: SessionFingerprint,
        committed_fingerprint_commitment: str,
        expected_kem_key_id: str | None = None,
    ) -> DecryptedMarkedOutput:
        """Unwrap CEK, decrypt PDF in memory, verify watermark commitment, and embed DCT watermark."""
        # Verify watermark payload matches the signed/committed fingerprint commitment before embedding.
        recomputed_commitment = compute_fingerprint_commitment(
            payload=fingerprint.payload,
            document_id=document_id,
            session_id=session_id,
        )
        if recomputed_commitment != committed_fingerprint_commitment:
            raise CryptoError(
                "Watermark fingerprint payload does not match committed receipt fingerprint_commitment."
            )

        t0 = time.perf_counter()
        kem_sk = self.key_store.load_recipient_kem_secret_key(recipient_id)
        cek = unwrap_key_capsule(
            capsule=capsule,
            recipient_kem_secret_key=kem_sk,
            expected_recipient_id=recipient_id,
            expected_document_id=document_id,
            expected_protocol_version=PROTOCOL_VERSION,
            expected_kem_key_id=expected_kem_key_id,
        )
        plaintext_pdf = decrypt_document(
            ciphertext=ciphertext,
            nonce=nonce,
            cek=cek,
            aad=aad,
            expected_plaintext_sha256=expected_plaintext_sha256,
        )
        decryption_ms = (time.perf_counter() - t0) * 1000.0
        del cek

        embed_res = embed_watermark_into_pdf(plaintext_pdf, fingerprint.payload)
        del plaintext_pdf

        return DecryptedMarkedOutput(
            marked_pdf_bytes=embed_res.marked_pdf_bytes,
            embed_result=embed_res,
            decryption_latency_ms=decryption_ms,
        )
