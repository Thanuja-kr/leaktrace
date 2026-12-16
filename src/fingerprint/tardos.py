"""Document-local symbol-symmetric research codes."""

import math
import secrets
from hashlib import sha256

import numpy as np

from src.crypto.signatures import canonical_json_bytes


def digest(x):
    return sha256(canonical_json_bytes(x)).hexdigest()


def generate(doc, ids, length=512, coalition=5):
    if (
        not 64 <= length <= 8192
        or not 1 <= len(ids) <= 256
        or len(set(ids)) != len(ids)
        or not 1 <= coalition <= 32
    ):
        raise ValueError("Unsupported code length, population or coalition")
    rng = secrets.SystemRandom()
    a = math.asin(math.sqrt(1 / (10 * coalition)))
    p = [math.sin(rng.uniform(a, math.pi / 2 - a)) ** 2 for _ in range(length)]
    words = {}
    for rid in ids:
        while True:
            w = "".join("1" if rng.random() < q else "0" for q in p)
            if w not in words.values():
                words[rid] = w
                break
    return dict(
        version="LT2.1",
        document=doc,
        nonce=secrets.token_hex(16),
        coalition=coalition,
        p=p,
        words=words,
    )


def identity(book, rid, sid):
    return dict(
        version=book["version"],
        document=book["document"],
        session=sid,
        alias=digest([book["nonce"], rid])[:24],
        book=digest(book),
        code=digest(book["words"][rid]),
    )


def scores(book, symbols):
    y = np.asarray(symbols, dtype=float)
    p = np.array(book["p"])
    if y.shape != p.shape or not np.isin(y, [-1, 0, 1]).all():
        raise ValueError("Use 0, 1 or -1 for erasure")
    mask = y >= 0
    weights = np.where(mask, 2 * y - 1, 0) / np.sqrt(p * (1 - p) * max(1, mask.sum()))
    return {
        k: float((np.frombuffer(v.encode(), dtype="u1") - 48 - p) @ weights)
        for k, v in book["words"].items()
    }
