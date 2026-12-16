"""FastAPI extension for V2. Uses the existing service container."""

import csv
import io
import json
import re
import secrets
import textwrap
import threading

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import Response
from reportlab.pdfgen.canvas import Canvas

from src.blockchain.chain import require
from src.blockchain.network import Network
from src.blockchain.validator import save

from .collusion_analysis import analyze, issue
from .config import get_settings
from .research_v2 import advance, benchmark, isolated

router = APIRouter(prefix="/api/v2")
lock = threading.RLock()
net = None
progress = "Idle"


def network():
    global net
    with lock:
        root = get_settings().runtime_dir / "validators"
        if net is None or net.root != root:
            shutdown()
            net = Network(root)
        return net


def shutdown():
    global net
    if net:
        net.close()
        net = None


def update(label):
    global progress
    progress = label


def run_path(run):
    if not re.fullmatch("[a-f0-9]{24}", run):
        raise HTTPException(400, "Invalid study ID")
    return get_settings().runtime_dir / "research" / run / "state.json"


def read(run):
    path = run_path(run)
    if not path.exists():
        raise HTTPException(404, "Study not found")
    return json.loads(path.read_text())


def execute(fn):
    with lock:
        try:
            return fn()
        except (ValueError, KeyError, IndexError) as e:
            raise HTTPException(409, str(e)) from e
        finally:
            update("Idle")


@router.get("/status")
def status():
    return {"progress": progress}


@router.get("/chain/{chain}")
def chain_data(chain: str):
    if chain != "local":
        run_path(chain)
    return execute(lambda: network().status(chain))


@router.post("/release")
def release(data: dict):
    from .main import _get_services

    return execute(
        lambda: issue(
            _get_services(),
            network(),
            "local",
            data["document_id"],
            data["recipient_id"],
            data["request_id"],
        )
    )


@router.post("/analyze/{doc}")
def analyze_upload(doc: str, file: UploadFile = File(...), alpha: float = 0.05):
    from .main import _get_services

    def work():
        result = analyze(
            _get_services(), network(), "local", doc, file.file.read(26214401), alpha
        )
        save(
            get_settings().runtime_dir / (result["investigation"] + ".analysis"), result
        )
        return result

    return execute(work)


@router.get("/studies")
def studies():
    root = get_settings().runtime_dir / "research"
    return [
        p.parent.name
        for p in sorted(
            root.glob("*/state.json"), key=lambda p: p.stat().st_mtime, reverse=True
        )
        if re.fullmatch("[a-f0-9]{24}", p.parent.name)
    ]


@router.get("/study/{run}")
def study(run: str):
    return read(run)


@router.post("/study/{run}/{stage}")
def step(run: str, stage: int, data: dict):
    run_path(run)
    return execute(
        lambda: advance(
            get_settings(), network(), run, stage, data.get("case", "pair"), update
        )
    )


@router.post("/benchmark/{run}")
def measure(run: str, data: dict):
    def work():
        state = read(run)
        require(len(state["copies"]) == 5, "Issue five copies first")
        state["benchmark"] = benchmark(
            isolated(get_settings(), run),
            network(),
            state,
            bool(data.get("extended")),
            update,
        )
        save(run_path(run), state)
        return state

    return execute(work)


@router.post("/faults")
def faults():
    def work():
        settings = get_settings()
        run = "fault-" + secrets.token_hex(8)
        svc = isolated(settings, run)
        other = Network(svc.settings.runtime_dir / "nodes")
        try:
            for n in range(4):
                state = advance(settings, other, run, n)
            other.stop("C")
            row = issue(svc, other, run, state["document"], "demo-B", "one")
            other.stop("B")
            try:
                issue(svc, other, run, state["document"], "demo-C", "two")
                denial = "Unexpected release"
            except ValueError as e:
                denial = str(e)
            other.start("B")
            other.start("C")
            check = other.status(run)
            return dict(
                normal=state["copies"]["A"]["block"],
                one_offline=row["block"],
                two_offline=denial,
                restored_heights=[x.get("height") for x in check["nodes"].values()],
            )
        finally:
            other.close()

    return execute(work)


@router.get("/copy/{run}/{letter}")
def copy_pdf(run: str, letter: str):
    sid = read(run)["copies"][letter]["session"]
    raw, _ = isolated(get_settings(), run).decryption.get_marked_pdf_bytes(sid)
    return Response(
        raw,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=study.pdf"},
    )


def pdf_report(data):
    stream = io.BytesIO()
    c = Canvas(stream)
    if "benchmark" in data:
        b = data["benchmark"]
        c.setFillColorRGB(0.04, 0.1, 0.19)
        c.rect(0, 700, 610, 160, fill=1, stroke=0)
        c.setFillColorRGB(0.26, 0.88, 0.95)
        c.setFont("Helvetica-Bold", 22)
        c.drawString(40, 778, "LeakTrace   /   Research summary")
        c.setFont("Helvetica", 11)
        c.drawString(40, 745, "Study " + data["run"] + "     |     Synthetic data only")
        c.setFillColorRGB(0.06, 0.15, 0.25)
        c.setFont("Helvetica-Bold", 14)
        c.drawString(40, 663, "Issued copies associated by each method")
        c.setFont("Helvetica", 10)
        c.drawString(
            40,
            638,
            "A  Blind extraction        B  Reference mixtures        C  Tardos-style scores",
        )
        c.setFont("Courier-Bold", 10)
        c.drawString(40, 605, "Fixture        Truth     A           B           C")
        c.setFont("Courier", 10)
        for i, r in enumerate(b["rows"]["C"]):
            guesses = "".join(
                (b["rows"][m][i]["selected"] or "-").ljust(12) for m in "ABC"
            )
            c.drawString(
                40,
                585 - 19 * i,
                r["case"].ljust(15) + (r["truth"] or "-").ljust(10) + guesses,
            )
        c.setFont("Helvetica-Bold", 13)
        c.drawString(40, 395, "Method C   /   Attribution reliability")
        c.setFont("Helvetica", 11)
        for i, k in enumerate(
            [
                "at_least_one",
                "exact",
                "family_wise",
                "inconclusive",
                "correct_rejection",
            ]
        ):
            metric = b["metrics"]["C"][k]
            c.drawString(40, 365 - i * 22, k.replace("_", " ").title())
            c.drawString(
                240,
                365 - i * 22,
                str(metric["numerator"]) + " / " + str(metric["denominator"]),
            )
        c.drawString(40, 220, "EXPERIMENTAL - INSUFFICIENT CALIBRATION")
        c.drawString(
            40,
            196,
            "One source document. Repeated fixtures are correlated. A dash means no association.",
        )
        c.drawString(
            40,
            172,
            "An issued copy or signed receipt cannot independently establish personal guilt.",
        )
        c.drawString(
            40, 130, "The following appendix contains the measured study records."
        )
        c.showPage()
    y = 0
    for line in json.dumps(data, indent=2, ensure_ascii=False).splitlines():
        for part in textwrap.wrap(line, 95):
            if y < 50:
                if y:
                    c.showPage()
                c.setFont("Helvetica-Bold", 16)
                c.drawString(36, 800, "LeakTrace  /  Research evidence")
                c.setFont("Helvetica", 10)
                c.drawString(
                    36,
                    777,
                    "Experimental associations do not establish personal guilt. Physical calibration is insufficient.",
                )
                c.setFont("Courier", 9)
                y = 752
            c.drawString(36, y, part)
            y -= 12
    c.save()
    return stream.getvalue()


@router.get("/export/{key}/{fmt}")
def export(key: str, fmt: str):
    if fmt == "chain":
        data = chain_data(key)
        fmt = "json"
    else:
        run_path(key)
        path = get_settings().runtime_dir / (key + ".analysis")
        data = json.loads(path.read_text()) if path.exists() else read(key)
    if fmt == "pdf":
        content = pdf_report(data)
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["method", "case", "truth", "selected", "outcome", "ms"])
        for k, rows in data["benchmark"]["rows"].items():
            for r in rows:
                writer.writerow(
                    [k, r["case"], r["truth"], r["selected"], r["outcome"], r["ms"]]
                )
        content = out.getvalue()
    elif fmt == "json":
        content = json.dumps(data, indent=2)
    else:
        raise HTTPException(404)
    return Response(
        content,
        media_type="application/" + fmt,
        headers={"Content-Disposition": f"attachment; filename=LeakTrace-{key}.{fmt}"},
    )

@router.post("/interactive/{run}/{index}")
def interactive(run:str,index:int,data:dict):
    from .integrated import demo_step
    run_path(run)
    return execute(lambda:demo_step(get_settings(),network(),run,index,data.get("case","pair"),update))


@router.get("/operation")
def operation():
    from .integrated import manifest
    from .database import Database
    cfg=get_settings()
    local=cfg.ledger_mode=="local" and not cfg.ledger_node_urls and all(
        not str(x).startswith(("//", chr(92)*2)) for x in (cfg.runtime_dir,cfg.db_path,cfg.data_dir,cfg.keys_dir,cfg.results_dir))
    verified=False
    try:
        receipt=json.loads((cfg.project_root/"LeakTrace_Research_Results/offline-manifest.json").read_text())
        verified=local and receipt==manifest(cfg.project_root)
    except (OSError,ValueError):
        pass
    result=dict(local=local,verified=verified,operational=Database(cfg.db_path).is_healthy(),available=None,quorum=False)
    try:
        status=network().status("local")
        result.update(available=sum(x["online"] for x in status["nodes"].values()),quorum=status["quorum"])
    except Exception:
        result.update(available=0)
    return result
