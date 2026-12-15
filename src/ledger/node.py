"""Individual permissioned LeakTrace ledger node implementation (Phase 6)."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any

from src.crypto.signatures import (
    LEDGER_ENTRY_DOMAIN,
    canonical_json_bytes,
    sign_domain_payload,
    verify_domain_payload,
)
from src.ledger.checkpoint import build_checkpoint_payload, checkpoint_digest_hex, sign_checkpoint
from src.ledger.merkle import compute_merkle_root, generate_inclusion_proof, hash_leaf
from src.ledger.storage import LedgerStorage
from src.services.config import PROTOCOL_VERSION
from src.services.errors import LedgerTamperError, NotFoundError, QuorumError, ReplayError
from src.services.receipts import receipt_digest_hex, verify_receipt_signature

GENESIS_PREV_HASH = "0" * 64


def compute_entry_hash(
    seq_index: int,
    prev_entry_hash: str,
    receipt_sha256: str,
    recipient_signature_b64: str,
) -> str:
    """Compute hash-linked ledger entry digest."""
    sig_digest = hashlib.sha256(recipient_signature_b64.encode("ascii")).hexdigest()
    material = f"{seq_index}|{prev_entry_hash}|{receipt_sha256}|{sig_digest}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class LedgerNode:
    """Independent permissioned ledger node with its own SQLite DB and ML-DSA-65 key pair."""

    def __init__(
        self,
        node_id: str,
        db_path: Path,
        public_key: bytes,
        secret_key: bytes,
        key_id: str,
    ) -> None:
        self.node_id = node_id
        self.storage = LedgerStorage(db_path=db_path, node_id=node_id)
        self.public_key = public_key
        self.secret_key = secret_key
        self.key_id = key_id

    @property
    def available(self) -> bool:
        """Return whether node is online/available."""
        return self.storage.is_available()

    def set_available(self, available: bool) -> None:
        """Toggle logical availability for controlled offline/quorum demonstrations."""
        self.storage.set_available(available)

    def verify_chain_integrity(self) -> dict[str, Any]:
        """Verify sequential indexing, hash links, node signatures, and Merkle consistency."""
        entries = self.storage.fetch_all_entries()
        prev_hash = GENESIS_PREV_HASH
        leaf_hashes: list[str] = []

        for expected_seq, entry in enumerate(entries):
            if entry["seq_index"] != expected_seq:
                raise LedgerTamperError(
                    f"Node '{self.node_id}' sequence gap at index {expected_seq}."
                )
            if entry["prev_entry_hash"] != prev_hash:
                raise LedgerTamperError(
                    f"Node '{self.node_id}' hash chain broken at seq {expected_seq}."
                )
            if (
                entry["session_id"] != entry["receipt"]["session_id"]
                or entry["document_id"] != entry["receipt"]["document_id"]
                or entry["recipient_id"] != entry["receipt"]["recipient_id"]
            ):
                raise LedgerTamperError(
                    f"Node '{self.node_id}' metadata mismatch against receipt at seq {expected_seq}."
                )

            recomputed_receipt_hash = receipt_digest_hex(entry["receipt"])
            if recomputed_receipt_hash != entry["receipt_sha256"]:
                raise LedgerTamperError(
                    f"Node '{self.node_id}' receipt tampering detected at seq {expected_seq}."
                )

            recomputed_entry_hash = compute_entry_hash(
                seq_index=expected_seq,
                prev_entry_hash=prev_hash,
                receipt_sha256=recomputed_receipt_hash,
                recipient_signature_b64=entry["recipient_signature_b64"],
            )
            if recomputed_entry_hash != entry["entry_hash"]:
                raise LedgerTamperError(
                    f"Node '{self.node_id}' entry hash mismatch at seq {expected_seq}."
                )

            expected_leaf = hash_leaf(recomputed_entry_hash)
            if expected_leaf != entry["merkle_leaf_hash"]:
                raise LedgerTamperError(
                    f"Node '{self.node_id}' Merkle leaf tampering at seq {expected_seq}."
                )

            node_payload = {
                "entry_hash": recomputed_entry_hash,
                "merkle_leaf_hash": expected_leaf,
                "node_id": self.node_id,
                "seq_index": expected_seq,
            }
            verify_domain_payload(
                public_key=self.public_key,
                domain=LEDGER_ENTRY_DOMAIN,
                payload=node_payload,
                signature_b64=entry["node_signature_b64"],
            )
            prev_hash = recomputed_entry_hash
            leaf_hashes.append(expected_leaf)

        merkle_root = compute_merkle_root(leaf_hashes)
        return {
            "node_id": self.node_id,
            "entry_count": len(entries),
            "merkle_root": merkle_root,
            "latest_entry_hash": prev_hash,
            "integrity_ok": True,
        }

    def commit_receipt(
        self,
        receipt: dict[str, Any],
        recipient_signature_b64: str,
        recipient_public_key: bytes,
        expected_recipient_key_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate recipient signature, reject duplicates, append hash-linked entry, and sign checkpoint."""
        if not self.available:
            raise QuorumError(f"Ledger node '{self.node_id}' is currently unavailable.")

        # Verify local node integrity before appending new records.
        self.verify_chain_integrity()

        verify_receipt_signature(
            receipt=receipt,
            signature_b64=recipient_signature_b64,
            recipient_dsa_public_key=recipient_public_key,
            expected_key_id=expected_recipient_key_id,
        )

        session_id = receipt["session_id"]
        if self.storage.fetch_entry_by_session(session_id) is not None:
            raise ReplayError(
                f"Duplicate receipt rejected on node '{self.node_id}' for session '{session_id}'."
            )

        entries = self.storage.fetch_all_entries()
        seq_index = len(entries)
        prev_hash = entries[-1]["entry_hash"] if entries else GENESIS_PREV_HASH
        receipt_canon_str = canonical_json_bytes(receipt).decode("utf-8")
        receipt_hash = receipt_digest_hex(receipt)
        entry_hash = compute_entry_hash(
            seq_index=seq_index,
            prev_entry_hash=prev_hash,
            receipt_sha256=receipt_hash,
            recipient_signature_b64=recipient_signature_b64,
        )
        leaf_hash = hash_leaf(entry_hash)

        node_entry_payload = {
            "entry_hash": entry_hash,
            "merkle_leaf_hash": leaf_hash,
            "node_id": self.node_id,
            "seq_index": seq_index,
        }
        node_sig_b64 = sign_domain_payload(self.secret_key, LEDGER_ENTRY_DOMAIN, node_entry_payload)
        created_at = datetime.now(timezone.utc).isoformat()
        entry_id = f"{self.node_id}-seq-{seq_index:06d}"

        entry_record = {
            "seq_index": seq_index,
            "entry_id": entry_id,
            "session_id": session_id,
            "document_id": receipt["document_id"],
            "recipient_id": receipt["recipient_id"],
            "receipt_json": receipt_canon_str,
            "receipt_sha256": receipt_hash,
            "recipient_signature_b64": recipient_signature_b64,
            "prev_entry_hash": prev_hash,
            "entry_hash": entry_hash,
            "merkle_leaf_hash": leaf_hash,
            "node_signature_b64": node_sig_b64,
            "created_at": created_at,
        }
        self.storage.append_entry(entry_record)

        leaf_hashes = [e["merkle_leaf_hash"] for e in entries] + [leaf_hash]
        merkle_root = compute_merkle_root(leaf_hashes)
        checkpoint = build_checkpoint_payload(
            seq_height=seq_index,
            entry_count=len(leaf_hashes),
            merkle_root=merkle_root,
            latest_entry_hash=entry_hash,
            protocol_version=receipt.get("protocol_version", PROTOCOL_VERSION),
        )
        cp_hash = checkpoint_digest_hex(checkpoint)
        cp_sig_b64 = sign_checkpoint(checkpoint, self.secret_key)
        self.storage.save_checkpoint(
            checkpoint_id=f"{self.node_id}-cp-{seq_index}",
            checkpoint=checkpoint,
            node_signature_b64=cp_sig_b64,
            created_at=created_at,
        )

        proof = generate_inclusion_proof(leaf_hashes, seq_index)
        return {
            "node_id": self.node_id,
            "key_id": self.key_id,
            "seq_index": seq_index,
            "entry_id": entry_id,
            "entry_hash": entry_hash,
            "merkle_leaf_hash": leaf_hash,
            "merkle_proof": proof,
            "checkpoint": checkpoint,
            "checkpoint_hash": cp_hash,
            "checkpoint_signature_b64": cp_sig_b64,
        }

    def sync_missing_entries(
        self,
        peer_entries: list[dict[str, Any]],
        trusted_recipient_pks: dict[str, bytes],
    ) -> int:
        """Synchronize missing verified entries from an up-to-date peer upon node restoration."""
        if not self.available:
            return 0
        self.verify_chain_integrity()
        local_entries = self.storage.fetch_all_entries()
        local_count = len(local_entries)
        for idx in range(min(local_count, len(peer_entries))):
            if (
                local_entries[idx]["entry_hash"] != peer_entries[idx]["entry_hash"]
                or local_entries[idx]["receipt_sha256"] != peer_entries[idx]["receipt_sha256"]
            ):
                raise LedgerTamperError(
                    f"Node '{self.node_id}' history diverges from peer at seq_index {idx}."
                )
        if len(peer_entries) <= local_count:
            return 0

        synced = 0
        for item in peer_entries[local_count:]:
            rec_id = item["receipt"]["recipient_id"]
            if rec_id not in trusted_recipient_pks:
                raise LedgerTamperError(
                    f"Cannot sync entry for unknown recipient '{rec_id}'."
                )
            self.commit_receipt(
                receipt=item["receipt"],
                recipient_signature_b64=item["recipient_signature_b64"],
                recipient_public_key=trusted_recipient_pks[rec_id],
            )
            synced += 1
        return synced

    def get_inclusion_proof(self, session_id: str) -> dict[str, Any]:
        """Return Merkle inclusion proof and signed checkpoint for a committed session."""
        if not self.available:
            raise QuorumError(f"Ledger node '{self.node_id}' is unavailable.")
        self.verify_chain_integrity()
        entries = self.storage.fetch_all_entries()
        target = next((e for e in entries if e["session_id"] == session_id), None)
        if target is None:
            raise NotFoundError(f"Session '{session_id}' not committed on node '{self.node_id}'.")
        leaf_hashes = [e["merkle_leaf_hash"] for e in entries]
        proof = generate_inclusion_proof(leaf_hashes, target["seq_index"])
        return {
            "node_id": self.node_id,
            "entry": target,
            "merkle_proof": proof,
            "checkpoint": build_checkpoint_payload(
                seq_height=entries[-1]["seq_index"],
                entry_count=len(entries),
                merkle_root=proof["root_hash"],
                latest_entry_hash=entries[-1]["entry_hash"],
            ),
        }

    def get_status(self) -> dict[str, Any]:
        """Return live availability, integrity status, height, and latest checkpoint info."""
        available = self.available
        entries = self.storage.fetch_all_entries()
        latest_cp = self.storage.fetch_latest_checkpoint()
        integrity_ok = False
        integrity_error: str | None = None
        try:
            self.verify_chain_integrity()
            integrity_ok = True
        except LedgerTamperError as exc:
            integrity_error = exc.message

        leaf_hashes = [e["merkle_leaf_hash"] for e in entries]
        return {
            "node_id": self.node_id,
            "key_id": self.key_id,
            "available": available,
            "integrity_ok": integrity_ok,
            "integrity_error": integrity_error,
            "entry_count": len(entries),
            "merkle_root": compute_merkle_root(leaf_hashes) if entries else None,
            "latest_entry_hash": entries[-1]["entry_hash"] if entries else GENESIS_PREV_HASH,
            "latest_checkpoint": latest_cp,
            "db_path": str(self.storage.db_path),
        }
