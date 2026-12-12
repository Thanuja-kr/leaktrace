"""Isolated local storage for software-managed recipient and ledger private keys."""

import base64
import json
import os
from pathlib import Path
import stat

from src.crypto.pqc import DSAKeyPair, KEMKeyPair, generate_dsa_keypair, generate_kem_keypair
from src.services.errors import NotFoundError


class LocalKeyStore:
    """Manages private keys separately from the authority SQLite database.

    NOTE (MVP boundary): Keys are software-managed on local filesystem storage
    with owner-restricted file permissions where supported by the OS. This does
    not substitute for certified HSM, smartcard, or TPM hardware enclaves.
    """

    def __init__(self, keys_root: Path) -> None:
        self.keys_root = keys_root
        self.recipients_dir = keys_root / "recipients"
        self.ledger_dir = keys_root / "ledger"
        self.trusted_public_dir = keys_root / "trusted_public"
        self.ensure_dirs()

    def ensure_dirs(self) -> None:
        """Ensure segregated key storage subdirectories exist."""
        for path in (
            self.keys_root,
            self.recipients_dir,
            self.ledger_dir,
            self.trusted_public_dir,
            self.trusted_public_dir / "recipients",
            self.trusted_public_dir / "ledger",
        ):
            path.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _write_restricted_file(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    def provision_recipient_keys(self, recipient_id: str) -> tuple[KEMKeyPair, DSAKeyPair]:
        """Generate and store separate ML-KEM-768 and ML-DSA-65 key pairs for a recipient."""
        kem_kp = generate_kem_keypair()
        dsa_kp = generate_dsa_keypair()

        rec_dir = self.recipients_dir / recipient_id
        self._write_restricted_file(rec_dir / "ml_kem_768.sk", kem_kp.secret_key)
        self._write_restricted_file(rec_dir / "ml_dsa_65.sk", dsa_kp.secret_key)
        (rec_dir / "public_keys.json").write_text(
            json.dumps(
                {
                    "recipient_id": recipient_id,
                    "kem_key_id": kem_kp.key_id,
                    "kem_public_key_b64": base64.b64encode(kem_kp.public_key).decode("ascii"),
                    "dsa_key_id": dsa_kp.key_id,
                    "dsa_public_key_b64": base64.b64encode(dsa_kp.public_key).decode("ascii"),
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        # Register public verification key separately for the standalone verifier.
        (self.trusted_public_dir / "recipients" / f"{recipient_id}.json").write_text(
            json.dumps(
                {
                    "recipient_id": recipient_id,
                    "dsa_key_id": dsa_kp.key_id,
                    "dsa_public_key_b64": base64.b64encode(dsa_kp.public_key).decode("ascii"),
                    "kem_key_id": kem_kp.key_id,
                    "kem_public_key_b64": base64.b64encode(kem_kp.public_key).decode("ascii"),
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        return kem_kp, dsa_kp

    def load_recipient_kem_secret_key(self, recipient_id: str) -> bytes:
        """Load a recipient's software-managed ML-KEM-768 secret key."""
        sk_path = self.recipients_dir / recipient_id / "ml_kem_768.sk"
        if not sk_path.exists():
            raise NotFoundError(f"ML-KEM private key not found for recipient '{recipient_id}'.")
        return sk_path.read_bytes()

    def load_recipient_dsa_secret_key(self, recipient_id: str) -> bytes:
        """Load a recipient's software-managed ML-DSA-65 secret key."""
        sk_path = self.recipients_dir / recipient_id / "ml_dsa_65.sk"
        if not sk_path.exists():
            raise NotFoundError(f"ML-DSA private key not found for recipient '{recipient_id}'.")
        return sk_path.read_bytes()

    def get_or_create_ledger_node_keypair(self, node_id: str) -> tuple[bytes, bytes, str]:
        """Load or generate a ledger node's ML-DSA-65 signing key pair."""
        node_dir = self.ledger_dir / node_id
        sk_path = node_dir / "node_ml_dsa_65.sk"
        pk_path = node_dir / "node_ml_dsa_65.pk"
        meta_path = node_dir / "node_key_meta.json"
        if sk_path.exists() and pk_path.exists() and meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            return pk_path.read_bytes(), sk_path.read_bytes(), meta["key_id"]

        kp = generate_dsa_keypair()
        self._write_restricted_file(sk_path, kp.secret_key)
        node_dir.mkdir(parents=True, exist_ok=True)
        pk_path.write_bytes(kp.public_key)
        meta_path.write_text(
            json.dumps({"node_id": node_id, "key_id": kp.key_id}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        (self.trusted_public_dir / "ledger" / f"{node_id}.json").write_text(
            json.dumps(
                {
                    "node_id": node_id,
                    "key_id": kp.key_id,
                    "public_key_b64": base64.b64encode(kp.public_key).decode("ascii"),
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        return kp.public_key, kp.secret_key, kp.key_id

    def load_trusted_public_registry(self) -> dict[str, dict[str, dict[str, str]]]:
        """Load independently persisted public keys for offline/standalone verification."""
        recipients: dict[str, dict[str, str]] = {}
        ledger_nodes: dict[str, dict[str, str]] = {}
        rec_dir = self.trusted_public_dir / "recipients"
        if rec_dir.exists():
            for path in sorted(rec_dir.glob("*.json")):
                item = json.loads(path.read_text(encoding="utf-8"))
                recipients[item["recipient_id"]] = item
        led_dir = self.trusted_public_dir / "ledger"
        if led_dir.exists():
            for path in sorted(led_dir.glob("*.json")):
                item = json.loads(path.read_text(encoding="utf-8"))
                ledger_nodes[item["node_id"]] = item
        return {"recipients": recipients, "ledger_nodes": ledger_nodes}
