"""SHA-256 Merkle tree, inclusion proofs, and tamper-evident proof verification."""

import hashlib
from typing import Any

from src.services.errors import LedgerTamperError


def hash_leaf(entry_hash_hex: str) -> str:
    """Domain-separated Merkle leaf hash (0x00 || entry_hash_bytes)."""
    raw = bytes.fromhex(entry_hash_hex)
    return hashlib.sha256(b"\x00" + raw).hexdigest()


def hash_pair(left_hex: str, right_hex: str) -> str:
    """Domain-separated Merkle internal node hash (0x01 || left || right)."""
    left = bytes.fromhex(left_hex)
    right = bytes.fromhex(right_hex)
    return hashlib.sha256(b"\x01" + left + right).hexdigest()


def build_merkle_levels(leaf_hashes: list[str]) -> list[list[str]]:
    """Build all Merkle tree levels bottom-up; level[-1][0] is the Merkle root."""
    if not leaf_hashes:
        return [[hashlib.sha256(b"LeakTrace:EmptyMerkleTree:v1").hexdigest()]]

    levels: list[list[str]] = [list(leaf_hashes)]
    current = list(leaf_hashes)
    while len(current) > 1:
        next_level: list[str] = []
        for idx in range(0, len(current), 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < len(current) else current[idx]
            next_level.append(hash_pair(left, right))
        levels.append(next_level)
        current = next_level
    return levels


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Return the Merkle root hex digest for a list of leaf hashes."""
    return build_merkle_levels(leaf_hashes)[-1][0]


def generate_inclusion_proof(leaf_hashes: list[str], index: int) -> dict[str, Any]:
    """Generate a Merkle inclusion proof for leaf at `index`."""
    if index < 0 or index >= len(leaf_hashes):
        raise LedgerTamperError(f"Merkle leaf index {index} out of range (0..{len(leaf_hashes) - 1}).")

    levels = build_merkle_levels(leaf_hashes)
    siblings: list[dict[str, str]] = []
    pos = index

    for level in levels[:-1]:
        if pos % 2 == 0:
            sibling_idx = pos + 1 if pos + 1 < len(level) else pos
            siblings.append({"position": "right", "hash": level[sibling_idx]})
        else:
            siblings.append({"position": "left", "hash": level[pos - 1]})
        pos //= 2

    return {
        "leaf_index": index,
        "leaf_hash": leaf_hashes[index],
        "tree_size": len(leaf_hashes),
        "siblings": siblings,
        "root_hash": levels[-1][0],
    }


def verify_merkle_proof(
    leaf_hash: str,
    proof: dict[str, Any],
    expected_root: str | None = None,
) -> bool:
    """Verify a Merkle inclusion proof deterministically; raise LedgerTamperError on tampering."""
    if not isinstance(proof, dict) or "siblings" not in proof or "root_hash" not in proof:
        raise LedgerTamperError("Malformed Merkle inclusion proof structure.")

    if proof.get("leaf_hash") != leaf_hash:
        raise LedgerTamperError("Merkle proof leaf hash does not match entry leaf hash.")

    computed = leaf_hash
    try:
        for step in proof["siblings"]:
            pos = step["position"]
            sib = step["hash"]
            if pos == "left":
                computed = hash_pair(sib, computed)
            elif pos == "right":
                computed = hash_pair(computed, sib)
            else:
                raise LedgerTamperError(f"Invalid Merkle proof sibling position '{pos}'.")
    except LedgerTamperError:
        raise
    except Exception as exc:
        raise LedgerTamperError("Invalid hex digest inside Merkle inclusion proof.") from exc

    if computed != proof["root_hash"]:
        raise LedgerTamperError("Merkle proof recomputed root does not match proof root_hash.")
    if expected_root is not None and computed != expected_root:
        raise LedgerTamperError("Merkle proof root does not match expected checkpoint merkle_root.")
    return True
