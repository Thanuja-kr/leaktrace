import json
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.signatures import canonical_json_bytes

from .tardos import digest, generate


def codebook(settings, doc, ids, length=512, coalition=5):
    key = settings.keys_dir / "codebook-v2.key"
    path = settings.runtime_dir / (digest(doc) + ".lt2")
    if not key.exists() and not path.exists():
        with key.open("xb") as f:
            f.write(secrets.token_bytes(32))
        key.chmod(0o600)
    cipher = AESGCM(key.read_bytes())
    if not path.exists():
        nonce = secrets.token_bytes(12)
        data = canonical_json_bytes(generate(doc, ids, length, coalition))
        with path.open("xb") as f:
            f.write(nonce + cipher.encrypt(nonce, data, doc.encode()))
    raw = path.read_bytes()
    return json.loads(cipher.decrypt(raw[:12], raw[12:], doc.encode()))
