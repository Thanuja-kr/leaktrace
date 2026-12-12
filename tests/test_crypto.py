"""Unit tests for Phase 2 (AES-256-GCM) and Phase 3 (ML-KEM-768, ML-DSA-65, capsules)."""

from pathlib import Path

import pytest

from src.crypto.capsules import create_key_capsule, derive_kek, unwrap_key_capsule
from src.crypto.envelope import (
    CEK_SIZE_BYTES,
    NONCE_SIZE_BYTES,
    build_document_aad,
    decrypt_document,
    encrypt_document,
    generate_content_key,
    sha256_hex,
)
from src.crypto.key_manager import LocalKeyStore
from src.crypto.pqc import (
    dsa_sign,
    dsa_verify,
    generate_dsa_keypair,
    generate_kem_keypair,
    kem_decapsulate,
    kem_encapsulate,
)
from src.crypto.signatures import RECEIPT_DOMAIN, sign_domain_payload, verify_domain_payload
from src.services.config import PROTOCOL_VERSION
from src.services.errors import CryptoError


def test_aes_gcm_roundtrip_and_single_ciphertext() -> None:
    """Encrypting once produces valid ciphertext, 256-bit CEK, 96-bit nonce, and hash."""
    plaintext = b"%PDF-1.4\nSynthetic PDF bytes for AES-GCM test.\n%%EOF"
    doc_id = "doc-001"
    envelope, cek = encrypt_document(plaintext, document_id=doc_id)

    assert len(cek) == CEK_SIZE_BYTES
    assert len(envelope.nonce) == NONCE_SIZE_BYTES
    assert envelope.plaintext_sha256 == sha256_hex(plaintext)
    assert envelope.ciphertext_sha256 == sha256_hex(envelope.ciphertext)
    assert cek not in envelope.ciphertext

    decrypted = decrypt_document(
        ciphertext=envelope.ciphertext,
        nonce=envelope.nonce,
        cek=cek,
        aad=envelope.aad,
        expected_plaintext_sha256=envelope.plaintext_sha256,
    )
    assert decrypted == plaintext


def test_aes_gcm_rejects_wrong_key_tampering_and_malformed_input() -> None:
    """Wrong key, modified ciphertext, wrong AAD, or malformed inputs are rejected."""
    plaintext = b"%PDF-1.4\nConfidential synthetic directive.\n%%EOF"
    envelope, cek = encrypt_document(plaintext, document_id="doc-002")

    wrong_key = generate_content_key()
    with pytest.raises(CryptoError):
        decrypt_document(envelope.ciphertext, envelope.nonce, wrong_key, envelope.aad)

    tampered_ct = bytearray(envelope.ciphertext)
    tampered_ct[0] ^= 0xFF
    with pytest.raises(CryptoError):
        decrypt_document(bytes(tampered_ct), envelope.nonce, cek, envelope.aad)

    wrong_aad = build_document_aad("doc-other", PROTOCOL_VERSION, envelope.plaintext_sha256)
    with pytest.raises(CryptoError):
        decrypt_document(envelope.ciphertext, envelope.nonce, cek, wrong_aad)

    with pytest.raises(CryptoError):
        decrypt_document(b"short", envelope.nonce, cek, envelope.aad)

    with pytest.raises(CryptoError):
        encrypt_document(b"", document_id="doc-empty")

    with pytest.raises(CryptoError):
        decrypt_document(envelope.ciphertext, b"short-nonce", cek, envelope.aad)


def test_ml_kem_768_agreement_and_capsule_roundtrip() -> None:
    """ML-KEM-768 shared secret + HKDF-SHA256 wraps and unwraps CEK for authorized recipient."""
    alice_kem = generate_kem_keypair()
    bob_kem = generate_kem_keypair()
    cek = generate_content_key()

    ct, ss_enc = kem_encapsulate(alice_kem.public_key)
    ss_dec = kem_decapsulate(alice_kem.secret_key, ct)
    assert ss_enc == ss_dec
    assert len(ss_enc) == 32

    kek_a = derive_kek(ss_enc, recipient_id="rec-a", document_id="doc-10")
    kek_b = derive_kek(ss_enc, recipient_id="rec-b", document_id="doc-10")
    assert kek_a != kek_b  # Domain separation per recipient

    capsule = create_key_capsule(
        cek=cek,
        recipient_kem_public_key=alice_kem.public_key,
        recipient_id="rec-a",
        document_id="doc-10",
        kem_key_id=alice_kem.key_id,
    )
    assert cek not in capsule.wrapped_cek
    assert cek not in capsule.kem_ciphertext

    unwrapped = unwrap_key_capsule(
        capsule=capsule,
        recipient_kem_secret_key=alice_kem.secret_key,
        expected_recipient_id="rec-a",
        expected_document_id="doc-10",
    )
    assert unwrapped == cek

    # Wrong recipient secret key must fail unwrapping
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule=capsule,
            recipient_kem_secret_key=bob_kem.secret_key,
            expected_recipient_id="rec-a",
            expected_document_id="doc-10",
        )

    # Wrong expected recipient ID must fail binding validation
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule=capsule,
            recipient_kem_secret_key=alice_kem.secret_key,
            expected_recipient_id="rec-b",
            expected_document_id="doc-10",
        )


def test_ml_dsa_65_signatures_and_tamper_rejection() -> None:
    """ML-DSA-65 signs canonical payloads and rejects tampered data or wrong keys."""
    alice_dsa = generate_dsa_keypair()
    bob_dsa = generate_dsa_keypair()

    msg = b"LeakTrace canonical test payload"
    sig = dsa_sign(alice_dsa.secret_key, msg)
    assert dsa_verify(alice_dsa.public_key, msg, sig) is True

    with pytest.raises(CryptoError):
        dsa_verify(alice_dsa.public_key, b"Tampered message", sig)

    with pytest.raises(CryptoError):
        dsa_verify(bob_dsa.public_key, msg, sig)

    receipt = {"session_id": "sess-1", "document_id": "doc-1", "recipient_id": "rec-a"}
    sig_b64 = sign_domain_payload(alice_dsa.secret_key, RECEIPT_DOMAIN, receipt)
    assert verify_domain_payload(alice_dsa.public_key, RECEIPT_DOMAIN, receipt, sig_b64) is True

    tampered_receipt = dict(receipt, recipient_id="rec-b")
    with pytest.raises(CryptoError):
        verify_domain_payload(alice_dsa.public_key, RECEIPT_DOMAIN, tampered_receipt, sig_b64)


def test_local_key_store_isolation(tmp_path: Path) -> None:
    """Private keys are stored separately from public registry and load cleanly."""
    store = LocalKeyStore(tmp_path / "keys")
    kem_kp, dsa_kp = store.provision_recipient_keys("rec-demo-1")

    assert store.load_recipient_kem_secret_key("rec-demo-1") == kem_kp.secret_key
    assert store.load_recipient_dsa_secret_key("rec-demo-1") == dsa_kp.secret_key

    registry = store.load_trusted_public_registry()
    assert "rec-demo-1" in registry["recipients"]
    assert registry["recipients"]["rec-demo-1"]["dsa_key_id"] == dsa_kp.key_id
