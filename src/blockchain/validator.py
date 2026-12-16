"""One loopback validator per process. Atomic snapshot includes persistent votes."""

import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from src.blockchain.chain import VOTE, genesis, require, validate, verify
from src.crypto.signatures import sign_domain_payload


def save(path, obj):
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(obj), encoding="utf8")
    os.replace(tmp, path)


def serve(folder, node):
    token = sys.stdin.readline().strip()
    path = folder / (node + ".json")
    sk = (folder / (node + ".key")).read_bytes()
    keys = json.loads((folder / "keys.json").read_text())

    def act(op, data):
        db = json.loads(path.read_text()) if path.exists() else {}
        name = data["chain"]
        registry = json.loads((folder / "registry.json").read_text())
        entry = db.setdefault(name, dict(history=[genesis(name)], votes={}))
        history = entry["history"]
        verify(history, name, keys, registry)
        if op == "health":
            return dict(node=node, history=history)
        if op == "sync":
            peer = data["history"]
            verify(peer, name, keys, registry)
            require(peer[: len(history)] == history, "Conflicting chain")
            for b in peer[1:]:
                require(
                    entry["votes"].get(str(b["header"]["height"]), b["hash"])
                    == b["hash"],
                    "Conflicting vote",
                )
            entry["history"] = peer
            save(path, db)
            return True
        require(op == "vote", "Unknown request")
        block = data["block"]
        validate(history, block, keys, registry, True)
        height = str(len(history))
        require(
            entry["votes"].setdefault(height, block["hash"]) == block["hash"],
            "Already voted",
        )
        save(path, db)
        return sign_domain_payload(sk, VOTE, block["header"])

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if not secrets.compare_digest(self.headers.get("Authorization", ""), token):
                return self.send_error(403)
            try:
                result = act(
                    self.path[1:],
                    json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                )
                payload = json.dumps(result).encode()
                self.send_response(200)
            except Exception as exc:
                self.send_response(409)
                payload = json.dumps(str(exc)).encode()
            self.end_headers()
            self.wfile.write(payload)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    print(server.server_port, flush=True)

    def watch():
        sys.stdin.readline()
        server.shutdown()

    threading.Thread(target=watch, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    serve(Path(sys.argv[1]), sys.argv[2])
