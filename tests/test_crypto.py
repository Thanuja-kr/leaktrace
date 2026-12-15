"""Unit tests for Phase 2 (AES-256-GCM) and Phase 3 (ML-KEM-768, ML-DSA-65, capsules)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.crypto.capsules import KeyCapsule, create_key_capsule, derive_kek, unwrap_key_capsule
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


def test_aes_gcm_rejects_modified_tag_nonce_and_plaintext_hash() -> None:
    """Explicitly reject modified GCM authentication tag, modified 12-byte nonce, and hash mismatch."""
    plaintext = b"%PDF-1.4\nStrict AEAD boundary check.\n%%EOF"
    envelope, cek = encrypt_document(plaintext, document_id="doc-aead-edge")

    # Modify final byte (inside 16-byte GCM authentication tag)
    bad_tag_ct = bytearray(envelope.ciphertext)
    bad_tag_ct[-1] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_document(bytes(bad_tag_ct), envelope.nonce, cek, envelope.aad)

    # Flip 1 bit in valid-length 96-bit nonce
    bad_nonce = bytearray(envelope.nonce)
    bad_nonce[0] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_document(envelope.ciphertext, bytes(bad_nonce), cek, envelope.aad)

    # Wrong expected plaintext SHA-256
    with pytest.raises(CryptoError):
        decrypt_document(
            envelope.ciphertext,
            envelope.nonce,
            cek,
            envelope.aad,
            expected_plaintext_sha256="0" * 64,
        )


def test_ml_kem_corrupted_decapsulation_and_capsule_tamper_and_expiry() -> None:
    """Corrupted KEM ciphertext, altered capsule fields, wrong key ID, and expired capsules fail."""
    alice_kem = generate_kem_keypair()
    cek = generate_content_key()
    past_exp = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    future_exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()

    capsule = create_key_capsule(
        cek=cek,
        recipient_kem_public_key=alice_kem.public_key,
        recipient_id="rec-a",
        document_id="doc-cap",
        kem_key_id=alice_kem.key_id,
        expires_at=future_exp,
    )
    assert (
        unwrap_key_capsule(
            capsule=capsule,
            recipient_kem_secret_key=alice_kem.secret_key,
            expected_recipient_id="rec-a",
            expected_document_id="doc-cap",
            expected_kem_key_id=alice_kem.key_id,
        )
        == cek
    )

    # Corrupted 1088-byte ML-KEM ciphertext -> implicit rejection -> AES-GCM unwrap fails
    bad_kem_ct = bytearray(capsule.kem_ciphertext)
    bad_kem_ct[10] ^= 0x80
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule=KeyCapsule(**{**capsule.__dict__, "kem_ciphertext": bytes(bad_kem_ct)}),
            recipient_kem_secret_key=alice_kem.secret_key,
            expected_recipient_id="rec-a",
            expected_document_id="doc-cap",
        )

    # Corrupted wrapped CEK & wrap nonce
    bad_wrapped = bytearray(capsule.wrapped_cek)
    bad_wrapped[-1] ^= 0x01
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule=KeyCapsule(**{**capsule.__dict__, "wrapped_cek": bytes(bad_wrapped)}),
            recipient_kem_secret_key=alice_kem.secret_key,
            expected_recipient_id="rec-a",
            expected_document_id="doc-cap",
        )

    bad_wrap_nonce = bytearray(capsule.wrap_nonce)
    bad_wrap_nonce[0] ^= 0x01
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule=KeyCapsule(**{**capsule.__dict__, "wrap_nonce": bytes(bad_wrap_nonce)}),
            recipient_kem_secret_key=alice_kem.secret_key,
            expected_recipient_id="rec-a",
            expected_document_id="doc-cap",
        )

    # Mismatched document ID, key ID, algorithm, and malformed length
    with pytest.raises(CryptoError):
        unwrap_key_capsule(capsule, alice_kem.secret_key, "rec-a", "doc-wrong")
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            capsule, alice_kem.secret_key, "rec-a", "doc-cap", expected_kem_key_id="kem-wrong"
        )
    with pytest.raises(CryptoError):
        unwrap_key_capsule(
            KeyCapsule(**{**capsule.__dict__, "kem_algorithm": "RSA-2048"}),
            alice_kem.secret_key,
            "rec-a",
            "doc-cap",
        )
    with pytest.raises(CryptoError):
        kem_decapsulate(alice_kem.secret_key, b"short-kem-ct")

    # Expired capsule rejected
    expired_cap = create_key_capsule(
        cek=cek,
        recipient_kem_public_key=alice_kem.public_key,
        recipient_id="rec-a",
        document_id="doc-exp",
        kem_key_id=alice_kem.key_id,
        expires_at=past_exp,
    )
    with pytest.raises(CryptoError):
        unwrap_key_capsule(expired_cap, alice_kem.secret_key, "rec-a", "doc-exp")


def test_ml_dsa_invalid_signature_bytes_and_encoding() -> None:
    """Modified signature bytes, invalid signature lengths, and invalid base64 fail safely."""
    dsa_kp = generate_dsa_keypair()
    msg = b"LeakTrace ML-DSA integrity message"
    sig = dsa_sign(dsa_kp.secret_key, msg)

    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0xFF
    with pytest.raises(CryptoError):
        dsa_verify(dsa_kp.public_key, msg, bytes(bad_sig))

    with pytest.raises(CryptoError):
        dsa_verify(dsa_kp.public_key, msg, sig[:-1])

    with pytest.raises(CryptoError):
        verify_domain_payload(dsa_kp.public_key, RECEIPT_DOMAIN, {"a": 1}, "not!valid!b64")
