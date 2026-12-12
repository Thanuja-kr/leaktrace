"""Tests for Phase 4 (Recipients), Phase 5 (Sessions/Receipts), and Phase 6 (3-Node Ledger)."""

import copy
from pathlib import Path
import sqlite3

import pytest

from src.crypto.key_manager import LocalKeyStore
from src.ledger.coordinator import LedgerCoordinator
from src.ledger.merkle import verify_merkle_proof
from src.ledger.quorum import verify_quorum_certificate
from src.services.database import Database
from src.services.errors import AuthorizationError, CryptoError, LedgerTamperError, QuorumError, ReplayError
from src.services.receipts import build_canonical_receipt, decode_public_key_b64, sign_receipt
from src.services.recipients import RecipientService
from src.services.sessions import SessionManager


def _setup_env(tmp_path: Path) -> tuple[Database, LocalKeyStore, RecipientService, SessionManager, LedgerCoordinator]:
    db = Database(tmp_path / "leaktrace.db")
    db.initialize()
    ks = LocalKeyStore(tmp_path / "keys")
    rec_svc = RecipientService(db=db, key_store=ks)
    sess_mgr = SessionManager(db=db)
    ledger = LedgerCoordinator(ledger_dir=tmp_path / "ledger", key_store=ks, threshold=2)
    return db, ks, rec_svc, sess_mgr, ledger


def _seed_doc(db: Database, doc_id: str) -> None:
    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO documents (
                document_id, title, original_filename, plaintext_sha256,
                ciphertext_sha256, nonce_b64, aad_json, ciphertext_path,
                plaintext_size_bytes, ciphertext_size_bytes, page_count, created_at
            )
            VALUES (?, 'Doc', 'doc.pdf', ?, ?, 'nonce', '{}', '/tmp/doc.enc', 100, 120, 1, '2026-01-01T00:00:00+00:00');
            """,
            (doc_id, "a" * 64, "b" * 64),
        )


def test_demo_recipients_and_revocation(tmp_path: Path) -> None:
    """Three demo recipients initialize cleanly, never expose private keys, and honor revocation."""
    _, _, rec_svc, _, _ = _setup_env(tmp_path)
    demos = rec_svc.ensure_demo_recipients()
    assert len(demos) == 3
    assert [d["department"] for d in demos] == [
        "Operations Department",
        "Research Department",
        "Administration Department",
    ]
    for d in demos:
        assert "secret" not in str(d).lower()
        assert d["authorized"] is True

    revoked = rec_svc.revoke_recipient("recipient-b")
    assert revoked["authorized"] is False
    with pytest.raises(AuthorizationError):
        rec_svc.require_authorized("recipient-b")


def test_signed_receipt_commit_two_of_three_and_one_node_failure(tmp_path: Path) -> None:
    """Two-node quorum succeeds; one-node availability blocks commit and key release."""
    db, ks, rec_svc, sess_mgr, ledger = _setup_env(tmp_path)
    _seed_doc(db, "doc-1")
    rec_svc.ensure_demo_recipients()
    alice = rec_svc.get_recipient("recipient-a")
    alice_dsa_sk = ks.load_recipient_dsa_secret_key("recipient-a")
    alice_dsa_pk = decode_public_key_b64(alice["dsa_public_key_b64"])

    # Session 1 with 1 node down -> 2-of-3 succeeds
    ledger.set_node_availability("node-3", False)
    sess1 = sess_mgr.create_session("doc-1", "recipient-a", "fp-111", "fp1:abc111")
    receipt1 = build_canonical_receipt(
        document_id="doc-1",
        document_hash="a" * 64,
        recipient_id="recipient-a",
        recipient_public_key_id=alice["dsa_key_id"],
        session_id=sess1["session_id"],
        fingerprint_commitment="fp1:abc111",
    )
    sig1 = sign_receipt(receipt1, alice_dsa_sk)
    sess_mgr.mark_signed(sess1["session_id"], receipt1, sig1)

    commit_res = ledger.commit_receipt(
        receipt=receipt1,
        recipient_public_key=alice_dsa_pk,
        recipient_signature_b64=sig1,
        expected_recipient_key_id=alice["dsa_key_id"],
    )
    assert commit_res["verification"]["valid"] is True
    assert len(commit_res["verification"]["verified_nodes"]) == 2
    sess_mgr.mark_committed(sess1["session_id"], commit_res["quorum_certificate"])
    sess_mgr.ensure_capsule_release_allowed(sess1["session_id"])

    # Session 2 with 2 nodes down -> only 1 node available -> quorum MUST fail
    ledger.set_node_availability("node-2", False)
    sess2 = sess_mgr.create_session("doc-1", "recipient-a", "fp-222", "fp1:abc222")
    receipt2 = build_canonical_receipt(
        document_id="doc-1",
        document_hash="a" * 64,
        recipient_id="recipient-a",
        recipient_public_key_id=alice["dsa_key_id"],
        session_id=sess2["session_id"],
        fingerprint_commitment="fp1:abc222",
    )
    sig2 = sign_receipt(receipt2, alice_dsa_sk)
    sess_mgr.mark_signed(sess2["session_id"], receipt2, sig2)

    with pytest.raises(QuorumError):
        ledger.commit_receipt(
            receipt=receipt2,
            recipient_public_key=alice_dsa_pk,
            recipient_signature_b64=sig2,
            expected_recipient_key_id=alice["dsa_key_id"],
        )
    # Capsule release remains strictly blocked
    with pytest.raises(ReplayError):
        sess_mgr.ensure_capsule_release_allowed(sess2["session_id"])

    # Restore node-3 -> peer sync catches up and 2-of-3 succeeds again
    ledger.set_node_availability("node-3", True)
    commit2 = ledger.commit_receipt(
        receipt=receipt2,
        recipient_public_key=alice_dsa_pk,
        recipient_signature_b64=sig2,
        expected_recipient_key_id=alice["dsa_key_id"],
    )
    assert commit2["verification"]["valid"] is True


def test_ledger_rejects_duplicate_receipt_and_duplicate_node_signatures(tmp_path: Path) -> None:
    """Duplicate session receipts and duplicate node quorum signatures are rejected."""
    db, ks, rec_svc, sess_mgr, ledger = _setup_env(tmp_path)
    _seed_doc(db, "doc-dup")
    rec_svc.ensure_demo_recipients()
    alice = rec_svc.get_recipient("recipient-a")
    alice_dsa_sk = ks.load_recipient_dsa_secret_key("recipient-a")
    alice_dsa_pk = decode_public_key_b64(alice["dsa_public_key_b64"])

    sess = sess_mgr.create_session("doc-dup", "recipient-a", "fp-dup", "fp1:dup")
    receipt = build_canonical_receipt(
        document_id="doc-dup",
        document_hash="b" * 64,
        recipient_id="recipient-a",
        recipient_public_key_id=alice["dsa_key_id"],
        session_id=sess["session_id"],
        fingerprint_commitment="fp1:dup",
    )
    sig = sign_receipt(receipt, alice_dsa_sk)
    commit = ledger.commit_receipt(receipt, alice_dsa_pk, sig, alice["dsa_key_id"])

    # Duplicate commit on same session is rejected
    with pytest.raises(ReplayError):
        ledger.nodes["node-1"].commit_receipt(receipt, sig, alice_dsa_pk, alice["dsa_key_id"])

    # Tampered receipt signature is rejected
    tampered_receipt = dict(receipt, document_id="doc-other")
    with pytest.raises(CryptoError):
        ledger.commit_receipt(tampered_receipt, alice_dsa_pk, sig, alice["dsa_key_id"])

    # Duplicate node signature in quorum certificate is rejected
    dup_cert = copy.deepcopy(commit["quorum_certificate"])
    dup_cert["approvals"] = [dup_cert["approvals"][0], copy.deepcopy(dup_cert["approvals"][0])]
    with pytest.raises(QuorumError):
        verify_quorum_certificate(
            dup_cert,
            trusted_node_public_keys=ledger.trusted_node_pks,
            expected_leaf_hash=commit["merkle_leaf_hash"],
        )

    # Forged label using identical signature under second node ID is also rejected
    forged_cert = copy.deepcopy(commit["quorum_certificate"])
    forged_cert["approvals"][1]["signature_b64"] = forged_cert["approvals"][0]["signature_b64"]
    with pytest.raises(QuorumError):
        verify_quorum_certificate(
            forged_cert,
            trusted_node_public_keys=ledger.trusted_node_pks,
            expected_leaf_hash=commit["merkle_leaf_hash"],
        )


def test_ledger_and_merkle_tamper_detection(tmp_path: Path) -> None:
    """Direct SQLite tampering and tampered Merkle proofs are detected cleanly."""
    db, ks, rec_svc, sess_mgr, ledger = _setup_env(tmp_path)
    _seed_doc(db, "doc-tamper")
    rec_svc.ensure_demo_recipients()
    alice = rec_svc.get_recipient("recipient-a")
    alice_dsa_sk = ks.load_recipient_dsa_secret_key("recipient-a")
    alice_dsa_pk = decode_public_key_b64(alice["dsa_public_key_b64"])

    sess = sess_mgr.create_session("doc-tamper", "recipient-a", "fp-t", "fp1:tamper")
    receipt = build_canonical_receipt(
        document_id="doc-tamper",
        document_hash="c" * 64,
        recipient_id="recipient-a",
        recipient_public_key_id=alice["dsa_key_id"],
        session_id=sess["session_id"],
        fingerprint_commitment="fp1:tamper",
    )
    sig = sign_receipt(receipt, alice_dsa_sk)
    commit = ledger.commit_receipt(receipt, alice_dsa_pk, sig, alice["dsa_key_id"])

    # Tamper Merkle proof root
    bad_proof = copy.deepcopy(commit["quorum_certificate"]["merkle_proof"])
    bad_proof["root_hash"] = "f" * 64
    with pytest.raises(LedgerTamperError):
        verify_merkle_proof(commit["merkle_leaf_hash"], bad_proof, commit["quorum_certificate"]["checkpoint"]["merkle_root"])

    # Tamper SQLite row directly on node-1
    conn = sqlite3.connect(tmp_path / "ledger" / "node-1.db")
    conn.execute("UPDATE ledger_entries SET recipient_id = 'recipient-evil' WHERE seq_index = 0;")
    conn.execute("UPDATE ledger_entries SET receipt_json = replace(receipt_json, 'recipient-a', 'recipient-evil') WHERE seq_index = 0;")
    conn.commit()
    conn.close()

    with pytest.raises(LedgerTamperError):
        ledger.nodes["node-1"].verify_chain_integrity()
    cluster = ledger.check_cluster_consistency()
    assert cluster["consistent"] is False
    assert "node-1" in cluster["tampered_nodes"]
