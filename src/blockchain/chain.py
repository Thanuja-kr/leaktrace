from datetime import datetime, timezone

from src.crypto.signatures import sign_domain_payload, verify_domain_payload
from src.fingerprint.tardos import digest
from src.ledger.merkle import (
    compute_merkle_root,
    generate_inclusion_proof,
    hash_leaf,
    verify_merkle_proof,
)

VOTE = b"LT2:vote|"
TX = b"LT2:issue|"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def transaction(chain, identity, receipt, pk, sk):
    body = dict(
        chain=chain,
        binding=digest(identity),
        session=identity["session"],
        document=identity["document"],
        alias=identity["alias"],
        receipt=digest(receipt),
        key=digest(pk.hex()),
    )
    return dict(body=body, signature=sign_domain_payload(sk, TX, body))


def genesis(chain):
    body = dict(
        version=2,
        chain=chain,
        height=0,
        previous="0" * 64,
        time="1970-01-01T00:00:00+00:00",
        count=0,
        ids=[],
        root=compute_merkle_root([]),
        proposer="genesis",
    )
    return dict(header=body, hash=digest(body), certificate={}, transactions=[])


def proposal(history, tx):
    prev = history[-1]
    tid = digest(tx)
    leaf = hash_leaf(tid)
    h = dict(
        version=2,
        chain=prev["header"]["chain"],
        height=len(history),
        previous=prev["hash"],
        time=datetime.now(timezone.utc).isoformat(),
        count=1,
        ids=[tid],
        root=compute_merkle_root([leaf]),
        proposer="authority",
    )
    return dict(
        header=h,
        hash=digest(h),
        transactions=[tx],
        proof=generate_inclusion_proof([leaf], 0),
        certificate={},
    )


def validate(history, block, keys, registry, voting=False):
    h = block["header"]
    (tx,) = block["transactions"]
    t = tx["body"]
    expected = proposal(history, tx)
    datetime.fromisoformat(h["time"])
    expected["header"]["time"] = h["time"]
    require(
        h == expected["header"] and digest(h) == block["hash"],
        "Invalid header, linkage or Merkle root",
    )
    require(
        set(block) == set(expected) and block["proof"] == expected["proof"],
        "Invalid proof",
    )
    verify_merkle_proof(hash_leaf(digest(tx)), block["proof"], h["root"])
    require(
        t["chain"] == h["chain"]
        and set(t)
        == {"chain", "binding", "session", "document", "alias", "receipt", "key"}
        and set(tx) == {"signature", "body"},
        "Invalid transaction",
    )
    require(
        all(isinstance(x, str) and x for x in t.values()), "Missing transaction fields"
    )
    require(
        all(
            t["session"] != b["transactions"][0]["body"]["session"] for b in history[1:]
        ),
        "Duplicate session",
    )
    require(
        all(
            len(t[field]) == 64 and len(bytes.fromhex(t[field])) == 32
            for field in ("receipt", "key", "binding")
        ),
        "Invalid commitment format",
    )
    pk = bytes.fromhex(registry[t["key"]])
    require(
        digest(pk.hex()) == t["key"]
        and verify_domain_payload(pk, TX, t, tx["signature"]),
        "Invalid recipient signature",
    )
    if not voting:
        votes = block["certificate"]
        require(len(votes) >= 2, "Quorum unavailable")
        for node, sig in votes.items():
            require(
                verify_domain_payload(bytes.fromhex(keys[node]), VOTE, h, sig),
                "Invalid vote",
            )
    return True


def verify(history, chain, keys, registry):
    require(history and history[0] == genesis(chain), "Invalid genesis")
    for i, b in enumerate(history[1:], 1):
        validate(history[:i], b, keys, registry)
    return True
