"""Coordinator for the three-node permissioned LeakTrace ledger (Phase 6).

Prototype assumption note:
LeakTrace MVP coordinates three independent SQLite-backed ledger nodes via a
single coordinator process (or HTTP node endpoints in multi-container Docker
mode). It enforces real ML-DSA-65 receipt/checkpoint signatures and 2-of-3
quorum verification, but does not implement full asynchronous Byzantine fault-
tolerant (BFT) leader-election consensus.
"""

from pathlib import Path
from typing import Any

import httpx

from src.crypto.key_manager import LocalKeyStore
from src.ledger.node import LedgerNode
from src.ledger.quorum import verify_quorum_certificate
from src.services.config import DEFAULT_LEDGER_NODE_IDS
from src.services.errors import LedgerTamperError, NotFoundError, QuorumError


class LedgerCoordinator:
    """Coordinates receipt commitments, 2-of-3 quorum certificates, and node health."""

    def __init__(
        self,
        ledger_dir: Path,
        key_store: LocalKeyStore,
        threshold: int = 2,
        node_urls: tuple[str, ...] = (),
    ) -> None:
        self.ledger_dir = ledger_dir
        self.key_store = key_store
        self.threshold = threshold
        self.node_urls = node_urls
        self.nodes: dict[str, LedgerNode] = {}
        self.trusted_node_pks: dict[str, bytes] = {}
        self._init_nodes()

    def _init_nodes(self) -> None:
        for node_id in DEFAULT_LEDGER_NODE_IDS:
            pk, sk, key_id = self.key_store.get_or_create_ledger_node_keypair(node_id)
            self.trusted_node_pks[node_id] = pk
            self.nodes[node_id] = LedgerNode(
                node_id=node_id,
                db_path=self.ledger_dir / f"{node_id}.db",
                public_key=pk,
                secret_key=sk,
                key_id=key_id,
            )

    def _use_http_mode(self) -> bool:
        return bool(self.node_urls)

    def get_node_statuses(self) -> list[dict[str, Any]]:
        """Query live status of all three ledger nodes."""
        if self._use_http_mode():
            statuses: list[dict[str, Any]] = []
            for idx, url in enumerate(self.node_urls):
                fallback_id = DEFAULT_LEDGER_NODE_IDS[idx] if idx < len(DEFAULT_LEDGER_NODE_IDS) else f"node-{idx+1}"
                try:
                    resp = httpx.get(f"{url}/status", trust_env=False, timeout=3.0)
                    if resp.status_code == 200:
                        statuses.append(resp.json())
                    else:
                        statuses.append({"node_id": fallback_id, "available": False, "integrity_ok": False, "entry_count": 0, "url": url})
                except Exception:
                    statuses.append({"node_id": fallback_id, "available": False, "integrity_ok": False, "entry_count": 0, "url": url})
            return statuses
        return [self.nodes[nid].get_status() for nid in DEFAULT_LEDGER_NODE_IDS]

    def set_node_availability(self, node_id: str, available: bool) -> dict[str, Any]:
        """Controlled demonstration toggle for making a node unavailable or restoring it."""
        if self._use_http_mode():
            idx = list(DEFAULT_LEDGER_NODE_IDS).index(node_id)
            url = self.node_urls[idx]
            resp = httpx.post(f"{url}/availability", json={"available": available}, trust_env=False, timeout=5.0)
            resp.raise_for_status()
            return resp.json()

        if node_id not in self.nodes:
            raise NotFoundError(f"Unknown ledger node '{node_id}'.")
        node = self.nodes[node_id]
        node.set_available(available)
        if available:
            self._sync_node_from_peers(node)
        return node.get_status()

    def _sync_node_from_peers(self, target_node: LedgerNode) -> None:
        """Synchronize missing committed entries when an offline node is restored."""
        trusted = self.key_store.load_trusted_public_registry()["recipients"]
        import base64

        trusted_pks = {
            rid: base64.b64decode(meta["dsa_public_key_b64"])
            for rid, meta in trusted.items()
        }
        best_entries: list[dict[str, Any]] = []
        for nid, peer in self.nodes.items():
            if nid == target_node.node_id or not peer.available:
                continue
            try:
                peer.verify_chain_integrity()
                entries = peer.storage.fetch_all_entries()
                if len(entries) > len(best_entries):
                    best_entries = entries
            except LedgerTamperError:
                continue
        if best_entries:
            target_node.sync_missing_entries(best_entries, trusted_pks)

    def commit_receipt(
        self,
        receipt: dict[str, Any],
        recipient_public_key: bytes,
        recipient_signature_b64: str,
        expected_recipient_key_id: str | None = None,
    ) -> dict[str, Any]:
        """Submit signed receipt across nodes, verify consistency, and produce 2-of-3 quorum cert."""
        if self._use_http_mode():
            return self._commit_via_http(
                receipt=receipt,
                recipient_public_key=recipient_public_key,
                recipient_signature_b64=recipient_signature_b64,
                expected_recipient_key_id=expected_recipient_key_id,
            )

        available_nodes = [self.nodes[nid] for nid in DEFAULT_LEDGER_NODE_IDS if self.nodes[nid].available]
        if len(available_nodes) < self.threshold:
            raise QuorumError(
                f"Cannot reach {self.threshold}-of-3 ledger quorum: only {len(available_nodes)} node(s) available."
            )

        # Sync lagging healthy nodes first (tolerating 1 faulty/tampered node) so all
        # healthy nodes start at the same height before appending the new receipt.
        failed_sync_nodes: set[str] = set()
        errors: list[str] = []
        for node in available_nodes:
            try:
                self._sync_node_from_peers(node)
            except (QuorumError, LedgerTamperError) as exc:
                errors.append(f"{node.node_id}: {exc.message}")
                failed_sync_nodes.add(node.node_id)

        results: list[dict[str, Any]] = []
        for node in available_nodes:
            if node.node_id in failed_sync_nodes:
                continue
            try:
                res = node.commit_receipt(
                    receipt=receipt,
                    recipient_signature_b64=recipient_signature_b64,
                    recipient_public_key=recipient_public_key,
                    expected_recipient_key_id=expected_recipient_key_id,
                )
                results.append(res)
            except (QuorumError, LedgerTamperError) as exc:
                errors.append(f"{node.node_id}: {exc.message}")

        return self._assemble_quorum_result(results, errors)

    def _commit_via_http(
        self,
        receipt: dict[str, Any],
        recipient_public_key: bytes,
        recipient_signature_b64: str,
        expected_recipient_key_id: str | None,
    ) -> dict[str, Any]:
        import base64

        payload = {
            "receipt": receipt,
            "recipient_signature_b64": recipient_signature_b64,
            "recipient_public_key_b64": base64.b64encode(recipient_public_key).decode("ascii"),
            "expected_recipient_key_id": expected_recipient_key_id,
        }
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        for url in self.node_urls:
            try:
                resp = httpx.post(f"{url}/commit", json=payload, trust_env=False, timeout=5.0)
                if resp.status_code == 200:
                    results.append(resp.json())
                else:
                    errors.append(f"{url}: HTTP {resp.status_code}")
            except Exception as exc:
                errors.append(f"{url}: {exc}")
        return self._assemble_quorum_result(results, errors)

    def _assemble_quorum_result(
        self,
        results: list[dict[str, Any]],
        errors: list[str],
    ) -> dict[str, Any]:
        if len(results) < self.threshold:
            raise QuorumError(
                f"Ledger quorum failed ({len(results)}/{self.threshold} nodes committed). Details: {'; '.join(errors)}"
            )

        # Group approvals by identical checkpoint_hash; require >= threshold matching approvals.
        by_cp_hash: dict[str, list[dict[str, Any]]] = {}
        for item in results:
            by_cp_hash.setdefault(item["checkpoint_hash"], []).append(item)

        best_group = max(by_cp_hash.values(), key=len)
        if len(best_group) < self.threshold:
            raise LedgerTamperError(
                "Nodes failed to agree on an identical checkpoint hash for quorum approval."
            )

        reference = best_group[0]
        approvals = [
            {
                "node_id": item["node_id"],
                "key_id": item["key_id"],
                "checkpoint_hash": item["checkpoint_hash"],
                "signature_b64": item["checkpoint_signature_b64"],
            }
            for item in best_group
        ]
        quorum_cert = {
            "threshold": self.threshold,
            "checkpoint": reference["checkpoint"],
            "checkpoint_hash": reference["checkpoint_hash"],
            "merkle_proof": reference["merkle_proof"],
            "approvals": approvals,
        }
        verification = verify_quorum_certificate(
            quorum_cert=quorum_cert,
            trusted_node_public_keys=self.trusted_node_pks,
            expected_leaf_hash=reference["merkle_leaf_hash"],
            threshold=self.threshold,
        )
        return {
            "quorum_certificate": quorum_cert,
            "verification": verification,
            "merkle_leaf_hash": reference["merkle_leaf_hash"],
            "entry_hash": reference["entry_hash"],
            "seq_index": reference["seq_index"],
        }

    def check_cluster_consistency(self) -> dict[str, Any]:
        """Verify integrity across all nodes and confirm live nodes share identical Merkle roots."""
        statuses = self.get_node_statuses()
        available_roots = {
            s["node_id"]: s["merkle_root"]
            for s in statuses
            if s["available"] and s["integrity_ok"]
        }
        tampered = [s["node_id"] for s in statuses if not s["integrity_ok"]]
        unique_roots = set(available_roots.values())
        consistent = len(tampered) == 0 and len(unique_roots) <= 1
        return {
            "consistent": consistent,
            "tampered_nodes": tampered,
            "available_count": sum(1 for s in statuses if s["available"]),
            "quorum_ready": sum(1 for s in statuses if s["available"] and s["integrity_ok"]) >= self.threshold,
            "nodes": statuses,
        }

    def list_committed_receipts(self) -> list[dict[str, Any]]:
        """List committed ledger records from the highest available healthy node."""
        if self._use_http_mode():
            for url in self.node_urls:
                try:
                    resp = httpx.get(f"{url}/entries", trust_env=False, timeout=3.0)
                    if resp.status_code == 200:
                        return resp.json().get("entries", [])
                except Exception:
                    continue
            return []

        best: list[dict[str, Any]] = []
        for nid in DEFAULT_LEDGER_NODE_IDS:
            node = self.nodes[nid]
            if node.available:
                try:
                    node.verify_chain_integrity()
                    entries = node.storage.fetch_all_entries()
                    if len(entries) >= len(best):
                        best = entries
                except LedgerTamperError:
                    continue
        return best

    def get_session_proof(self, session_id: str) -> dict[str, Any]:
        """Fetch inclusion proof and entry record for a committed session."""
        if self._use_http_mode():
            for url in self.node_urls:
                try:
                    resp = httpx.get(f"{url}/proofs/{session_id}", trust_env=False, timeout=3.0)
                    if resp.status_code == 200:
                        return resp.json()
                except Exception:
                    continue
            raise NotFoundError(f"No available ledger node holds session '{session_id}'.")

        tamper_exc: LedgerTamperError | None = None
        for nid in DEFAULT_LEDGER_NODE_IDS:
            node = self.nodes[nid]
            if node.available:
                try:
                    return node.get_inclusion_proof(session_id)
                except LedgerTamperError as exc:
                    tamper_exc = exc
                    continue
                except (NotFoundError, QuorumError):
                    continue
        if tamper_exc is not None:
            raise tamper_exc
        raise NotFoundError(f"No available ledger node holds session '{session_id}'.")
