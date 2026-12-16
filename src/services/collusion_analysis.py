import json
import secrets
import time

import numpy as np

from src.blockchain.chain import require, transaction
from src.blockchain.validator import save
from src.fingerprint.capacity import bits, channel
from src.fingerprint.codebook import codebook
from src.fingerprint.tardos import digest, identity
from src.services.decision_engine import decide
from src.services.receipts import decode_public_key_b64, verify_receipt_signature


class Release:
    def __init__(self, svc, network, chain, doc, rid):
        self.svc, self.network, self.chain, self.rid = svc, network, chain, rid
        self.book = codebook(
            svc.settings, doc, svc.distribution.get_document(doc)["recipient_ids"]
        )

    def commit(self, sid, receipt, pk):
        start = time.perf_counter()
        ident = identity(self.book, self.rid, sid)
        self.binding = digest(ident)
        sk = self.svc.key_store.load_recipient_dsa_secret_key(self.rid)
        tx = transaction(self.chain, ident, receipt, pk, sk)
        self.block = self.network.commit(self.chain, tx, pk)
        self.ms = round((time.perf_counter() - start) * 1000, 2)

    def embed(self, raw):
        return channel(raw, self.book, self.binding, self.rid)


def issue(svc, net, chain, doc, rid, request_id):
    with net.lock:
        require(
            isinstance(request_id, str) and 0 < len(request_id) <= 128,
            "Request identifier required",
        )
        svc.recipients.require_authorized(rid)
        path = svc.settings.runtime_dir / (digest(["release", request_id]) + ".request")
        if path.exists():
            cached = json.loads(path.read_text())
            require(
                cached["document"] == doc and cached["recipient"] == rid,
                "Request identifier conflict",
            )
            require(
                "session" in cached,
                "Previous attempt interrupted or denied. Inspect history before a new request.",
            )
            return cached
        gate = Release(svc, net, chain, doc, rid)
        row = dict(document=doc, recipient=rid)
        save(path, row)
        start = time.perf_counter()
        s = svc.decryption.execute_decryption_session(doc, rid, research=gate)
        row.update(
            session=s["session_id"],
            block=gate.block["hash"],
            commit_ms=gate.ms,
            release_ms=round((time.perf_counter() - start) * 1000, 2),
            unwrap_ms=s["decryption_latency_ms"],
        )
        save(path, row)
        return row


def analyze(svc, net, chain, doc, raw, alpha=0.05):
    start = time.perf_counter()
    book = codebook(
        svc.settings, doc, svc.distribution.get_document(doc)["recipient_ids"]
    )
    marker, y, tag, capacity = channel(raw, book)
    if not marker:
        y[:] = -1
    decision = decide(book, y, marker, alpha)
    selected = decision.pop("selected")
    values = decision.pop("scores")
    status = net.status(chain)
    refs = {rid: [] for rid in values}
    for block in status["blocks"][1:]:
        body = block["transactions"][0]["body"]
        if body["document"] != doc:
            continue
        sid = body["session"]
        try:
            s = svc.sessions.get_session(sid)
            rid = s["recipient_id"]
            r = svc.recipients.get_recipient(rid)
            pk = decode_public_key_b64(r["dsa_public_key_b64"])
            receipt = s["receipt"]
            valid = (
                s["state"] == "RELEASED"
                and s["document_id"] == doc
                and receipt["session_id"] == sid
                and receipt["recipient_id"] == rid
                and receipt["document_id"] == doc
                and digest(receipt) == body["receipt"]
                and digest(pk.hex()) == body["key"]
                and digest(identity(book, rid, sid)) == body["binding"]
                and verify_receipt_signature(
                    receipt, s["receipt_signature_b64"], pk, r["dsa_key_id"]
                )
            )
            if valid:
                refs[rid].append(
                    dict(
                        session=sid,
                        block=block["hash"],
                        binding_match=bool(
                            np.array_equal(bits(body["binding"][:32]), tag)
                        ),
                    )
                )
        except Exception:
            continue
    if any(not refs[k] for k in selected):
        decision["outcome"] = "INVALID_EVIDENCE"
        selected = []
    rows = [
        dict(
            alias=identity(book, k, "")["alias"],
            score=round(values[k], 5),
            sessions=refs[k],
            associated=k in selected,
        )
        for k in sorted(values, key=values.get, reverse=True)
    ]
    return dict(
        **decision,
        candidates=rows,
        algorithm="LT2.1 symmetric",
        document=doc,
        capacity=capacity,
        marker=marker,
        investigation=secrets.token_hex(12),
        verified_sessions=sum(map(len, refs.values())),
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        notice="Scores associate issued copies. Receipt verification does not establish personal guilt.",
    )
