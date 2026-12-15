"""Two-of-three quorum certificate assembly and validation."""

from typing import Any

from src.ledger.checkpoint import checkpoint_digest_hex, verify_checkpoint_signature
from src.ledger.merkle import verify_merkle_proof
from src.services.errors import QuorumError


def verify_quorum_certificate(
    quorum_cert: dict[str, Any],
    trusted_node_public_keys: dict[str, bytes],
    expected_leaf_hash: str | None = None,
    threshold: int = 2,
) -> dict[str, Any]:
    """Validate a 2-of-3 quorum certificate against independently trusted node public keys.

    Enforces:
    - At least `threshold` distinct trusted node approvals.
    - Rejection of duplicate node IDs and duplicate signatures.
    - Valid ML-DSA-65 signature from each approving node over the EXACT SAME checkpoint.
    - Valid Merkle inclusion proof matching checkpoint["merkle_root"] (when leaf provided).
    """
    if not isinstance(quorum_cert, dict):
        raise QuorumError("Quorum certificate must be a JSON object.")

    checkpoint = quorum_cert.get("checkpoint")
    approvals = quorum_cert.get("approvals")
    merkle_proof = quorum_cert.get("merkle_proof")

    if not isinstance(checkpoint, dict) or not isinstance(approvals, list):
        raise QuorumError("Quorum certificate missing checkpoint or approvals list.")

    checkpoint_hash = checkpoint_digest_hex(checkpoint)
    if quorum_cert.get("checkpoint_hash") and quorum_cert["checkpoint_hash"] != checkpoint_hash:
        raise QuorumError("Quorum certificate checkpoint_hash mismatch.")

    seen_nodes: set[str] = set()
    seen_signatures: set[str] = set()
    verified_nodes: list[str] = []

    for approval in approvals:
        if not isinstance(approval, dict):
            raise QuorumError("Malformed node approval entry.")
        node_id = approval.get("node_id")
        sig_b64 = approval.get("signature_b64")
        approved_cp_hash = approval.get("checkpoint_hash")

        if not isinstance(node_id, str) or not isinstance(sig_b64, str):
            raise QuorumError("Node approval missing node_id or signature_b64.")
        if node_id in seen_nodes:
            raise QuorumError(f"Duplicate quorum approval from node '{node_id}'.")
        if sig_b64 in seen_signatures:
            raise QuorumError("Duplicate node signature detected in quorum certificate.")
        if approved_cp_hash is not None and approved_cp_hash != checkpoint_hash:
            raise QuorumError(f"Node '{node_id}' signed a different checkpoint hash.")
        if node_id not in trusted_node_public_keys:
            raise QuorumError(f"Untrusted or unknown ledger node '{node_id}'.")

        verify_checkpoint_signature(
            checkpoint=checkpoint,
            signature_b64=sig_b64,
            node_public_key=trusted_node_public_keys[node_id],
        )
        seen_nodes.add(node_id)
        seen_signatures.add(sig_b64)
        verified_nodes.append(node_id)

    if len(verified_nodes) < threshold:
        raise QuorumError(
            f"Ledger quorum not met: required {threshold} distinct valid node approvals, got {len(verified_nodes)}."
        )

    if expected_leaf_hash is not None:
        if not isinstance(merkle_proof, dict):
            raise QuorumError("Quorum certificate missing Merkle inclusion proof.")
        if "tree_size" in merkle_proof and merkle_proof["tree_size"] != checkpoint["entry_count"]:
            raise QuorumError("Merkle proof tree_size does not match checkpoint entry_count.")
        verify_merkle_proof(
            leaf_hash=expected_leaf_hash,
            proof=merkle_proof,
            expected_root=checkpoint["merkle_root"],
        )

    return {
        "valid": True,
        "threshold": threshold,
        "verified_nodes": verified_nodes,
        "checkpoint_hash": checkpoint_hash,
        "merkle_root": checkpoint["merkle_root"],
    }
