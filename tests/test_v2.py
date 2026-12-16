import json
from dataclasses import replace

from src.blockchain.network import Network
from src.services.config import get_settings
from src.services.research_v2 import advance


def test_study(tmp_path):
    settings = replace(get_settings(), runtime_dir=tmp_path)
    net = Network(tmp_path / "nodes")
    try:
        for n in range(11):
            print(n, flush=True)
            state = advance(settings, net, "test", n)
        assert state["analysis"]["marker"]
        assert not state["negative"]["marker"]
        assert len(state["copies"]) == 5
        assert advance(settings, net, "test", 3) == state
        from src.fingerprint.capacity import channel
        from src.fingerprint.codebook import codebook
        from src.services.collusion_analysis import analyze, issue
        from src.services.research_v2 import fixture, isolated
        from src.services.v2_api import pdf_report

        svc = isolated(settings, "test")
        doc = state["document"]
        assert issue(svc, net, "test", doc, "demo-A", "testA") == state["copies"]["A"]
        assert len(svc.sessions.list_sessions()) == 5
        assert pdf_report(state).startswith(b"%PDF")
        raw = fixture(svc, state, "single")
        other = codebook(svc.settings, "other", ["unknown"])
        assert not channel(raw, other)[0]
        with svc.db.connect() as conn:
            conn.execute(
                "UPDATE decryption_sessions SET receipt_signature_b64='invalid' WHERE recipient_id='demo-A'"
            )
        altered = analyze(svc, net, "test", doc, raw)
        assert altered["verified_sessions"] == 4
        assert not any(x["associated"] for x in altered["candidates"])
        print(json.dumps(state["benchmark"]["rows"]), flush=True)
    finally:
        net.close()
