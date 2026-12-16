import copy

import numpy as np
import pytest

from src.blockchain.chain import genesis, proposal, transaction, verify
from src.blockchain.network import Network
from src.crypto.pqc import generate_dsa_keypair
from src.fingerprint.capacity import layout
from src.fingerprint.tardos import generate, identity, scores
from src.services.decision_engine import decide
from src.services.statistical_evaluation import evaluate
from src.services.v2_api import pdf_report


def test_code():
    a = generate("doc", "ABCDE")
    assert len(set(a["words"].values())) == 5
    assert a != generate("doc", "ABCDE")
    assert identity(a, "A", "one") != identity(a, "A", "two")


def test_capacity():
    assert not layout([np.zeros((64, 64))], 512)["required_pages"]


def test_scoring():
    b = dict(p=[0.5, 0.5], words={"a": "10", "b": "01"})
    assert scores(b, [1, -1]) == {"a": 1, "b": -1}
    assert scores(b, [-1, -1]) == {"a": 0, "b": 0}


@pytest.mark.parametrize(
    "case", ["missing", "unknown", "individual", "uncalibrated", "ambiguous"]
)
def test_decision(case):
    book = dict(p=[0.5] * 256, words={"a": "1" * 256, "b": "0" * 256}, coalition=2)
    if case == "ambiguous":
        book["words"]["b"] = "1" * 255 + "0"
    result = decide(
        book,
        [-1 if case == "missing" else 1] * 256,
        case != "unknown",
        trials=1 if case == "uncalibrated" else 399,
    )
    assert result["selected"] == (["a"] if case == "individual" else [])


def test_errors():
    m = evaluate(
        [
            dict(truth="A", selected="AB", outcome="MULTIPLE_CANDIDATES"),
            dict(truth="", selected="", outcome="INCONCLUSIVE"),
        ]
    )
    assert m["family_wise"]["value"] == 0.5
    assert m["false_accusation"]["denominator"] == 9


def test_pdf():
    assert pdf_report(dict(test="result")).startswith(b"%PDF")


def test_nodes(tmp_path):
    net = Network(tmp_path)
    k = generate_dsa_keypair()
    pk = k.public_key

    def tx(s):
        return transaction(
            "test", dict(session=s, document="doc", alias="abc"), {}, pk, k.secret_key
        )

    try:
        assert net.status("test")["blocks"] == [genesis("test")]
        net.stop("C")
        net.commit("test", tx("x"), pk)
        with pytest.raises(ValueError):
            net.commit("test", tx("x"), pk)
        net.start("C")
        assert net.status("test")["nodes"]["C"]["height"] == 1
        net.stop("A")
        net.stop("B")
        with pytest.raises(ValueError):
            net.commit("test", tx("y"), pk)
        net.start("A")
        net.commit("test", tx("y"), pk)
        history = net.status("test")["blocks"]
        for key in ("root", "height", "previous"):
            altered = copy.deepcopy(history)
            altered[-1]["header"][key] = "wrong"
            with pytest.raises(ValueError):
                verify(altered, "test", net.keys, net.registry())
        for target in ["signature", "proof", "vote"]:
            altered = copy.deepcopy(history)
            if target == "signature":
                altered[-1]["transactions"][0]["signature"] = "AAAA"
            if target == "proof":
                altered[-1]["proof"]["leaf_index"] = 1
            if target == "vote":
                altered[-1]["certificate"]["A"] = "AAAA"
            with pytest.raises(Exception):
                verify(altered, "test", net.keys, net.registry())
        p = proposal(history, tx("z"))
        net.call("A", "vote", "test", block=p)
        net.stop("A")
        net.start("A")
        with pytest.raises(ValueError):
            net.call("A", "vote", "test", block=proposal(history, tx("other")))
    finally:
        net.close()
