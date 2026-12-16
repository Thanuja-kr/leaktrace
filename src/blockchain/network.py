import atexit
import json
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from src.crypto.pqc import generate_dsa_keypair

from .chain import digest, proposal, require, validate, verify
from .validator import save


class Network:
    def __init__(self, root):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.nodes = {}
        self.token = secrets.token_hex(32)
        self.http = build_opener(ProxyHandler({}))
        if not (root / "keys.json").exists():
            keys = {}
            for n in "ABC":
                pair = generate_dsa_keypair()
                (root / (n + ".key")).write_bytes(pair.secret_key)
                keys[n] = pair.public_key.hex()
            save(root / "keys.json", keys)
            save(root / "registry.json", {})
        self.keys = json.loads((root / "keys.json").read_text())
        atexit.register(self.close)
        for n in "ABC":
            self.start(n)

    def start(self, n):
        if n in self.nodes and self.nodes[n][0].poll() is None:
            return
        exe = (
            Path(sys.executable).with_name("python.exe")
            if sys.platform == "win32"
            else sys.executable
        )
        p = subprocess.Popen(
            [exe, "-m", "src.blockchain.validator", str(self.root), n],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        p.stdin.write(self.token + "\n")
        p.stdin.flush()
        self.nodes[n] = (p, int(p.stdout.readline()))

    def stop(self, n):
        p, _ = self.nodes.pop(n)
        p.stdin.close()
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.terminate()
            p.wait()

    def close(self):
        for n in list(self.nodes):
            self.stop(n)

    def call(self, n, op, chain, **args):
        p, port = self.nodes[n]
        require(p.poll() is None, "Validator exited")
        req = Request(
            f"http://127.0.0.1:{port}/{op}",
            json.dumps(dict(chain=chain, **args)).encode(),
            {"Authorization": self.token},
        )
        try:
            with self.http.open(req, timeout=8) as response:
                return json.load(response)
        except HTTPError as e:
            raise ValueError(json.load(e)) from e

    def registry(self):
        return json.loads((self.root / "registry.json").read_text())

    def status(self, chain):
        with self.lock:
            start = time.perf_counter()
            peers = {}
            states = {}
            for n in "ABC":
                try:
                    h = self.call(n, "health", chain)["history"]
                    verify(h, chain, self.keys, self.registry())
                    peers[n] = h
                    states[n] = dict(
                        online=True,
                        height=len(h) - 1,
                        tip=h[-1]["hash"],
                        port=self.nodes[n][1],
                        integrity=True,
                    )
                except Exception as e:
                    states[n] = dict(
                        online=False, error=str(e) if n in self.nodes else "Stopped"
                    )
            require(peers, "No verified validator history available")
            best = max(peers.values(), key=len)
            for n, h in peers.items():
                require(best[: len(h)] == h, "Validator histories disagree")
                if len(h) < len(best):
                    self.call(n, "sync", chain, history=best)
                    states[n].update(height=len(best) - 1, tip=best[-1]["hash"])
            return dict(
                nodes=states,
                blocks=best,
                quorum=len(peers) >= 2,
                verification_ms=round((time.perf_counter() - start) * 1000, 2),
            )

    def commit(self, chain, tx, pk):
        with self.lock:
            registry = self.registry()
            registry[digest(pk.hex())] = pk.hex()
            save(self.root / "registry.json", registry)
            status = self.status(chain)
            require(
                status["quorum"], "Two validator approvals required. Release blocked."
            )
            history = status["blocks"]
            block = proposal(history, tx)
            for n, state in status["nodes"].items():
                if state["online"]:
                    block["certificate"][n] = self.call(n, "vote", chain, block=block)
            validate(history, block, self.keys, registry)
            written = 0
            for n in block["certificate"]:
                if self.call(n, "sync", chain, history=history + [block]):
                    written += 1
            require(written >= 2, "Insufficient persisted copies")
            return block
