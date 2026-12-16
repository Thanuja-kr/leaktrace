"""Isolated research runs. Only internal synthetic files can be transformed."""

import copy
import io
import json
import time
from dataclasses import replace

import numpy as np
from reportlab.pdfgen.canvas import Canvas

from src.blockchain.chain import require, verify
from src.blockchain.validator import save
from src.fingerprint.capacity import channel, layout, render
from src.fingerprint.codebook import codebook
from src.fingerprint.tardos import digest, identity
from src.services.collusion_analysis import analyze, issue
from src.services.statistical_evaluation import evaluate
from src.watermark.dct_embed import compute_psnr, compute_ssim
from src.watermark.render import reassemble_images_to_pdf

IDS = ["demo-" + x for x in "ABCDE"]
CASES = {
    "single": "A",
    "pair": "AB",
    "trio": "ABC",
    "five": "ABCDE",
    "original": "",
    "unrelated": "",
    "compressed": "A",
    "masked": "A",
    "cropped": "A",
}


def synthetic(label):
    out = io.BytesIO()
    c = Canvas(out, pagesize=(384, 456))
    c.setFillColorRGB(0.03, 0.13, 0.24)
    c.rect(0, 360, 384, 96, fill=1)
    c.setFillColorRGB(0.3, 0.9, 1)
    c.setFont("Helvetica-Bold", 19)
    c.drawString(25, 406, "LeakTrace   /   Research")
    c.setFont("Helvetica", 11)
    c.drawString(25, 381, "SYNTHETIC DIRECTIVE     |     CONTROLLED STUDY")
    c.setFillColorRGB(0.1, 0.2, 0.3)
    c.drawString(25, 320, "Study " + label)
    for i in range(8):
        c.drawString(
            25, 280 - i * 26, f"Observation {i + 1}     " + digest([label, i])[:32]
        )
    c.drawString(25, 32, "Simulation only   /   No confidential information")
    c.save()
    return out.getvalue()


def isolated(settings, run):
    from src.services.main import ServiceContainer

    root = settings.runtime_dir / "research" / run
    return ServiceContainer(
        replace(
            settings,
            runtime_dir=root,
            keys_dir=root / "keys",
            data_dir=root / "data",
            db_path=root / "study.db",
            ledger_dir=root / "ledger",
            packages_dir=root / "packages",
            marked_dir=root / "marked",
            results_dir=root / "results",
            reports_dir=root / "reports",
            benchmarks_dir=root / "benchmarks",
            ledger_mode="local",
            ledger_node_urls=(),
        )
    )


def fixture(svc, state, case):
    if case == "original":
        return (svc.settings.data_dir / "original.pdf").read_bytes()
    if case == "unrelated":
        return synthetic("Independent control")
    pages = [
        render(svc.decryption.get_marked_pdf_bytes(state["copies"][k]["session"])[0])
        for k in CASES[case]
    ]
    img = (
        np.mean([p.images[0] for p in pages], axis=0, dtype="f").round().astype("uint8")
    )
    if case == "masked":
        img[: img.shape[0] // 3] = 255
    if case == "cropped":
        img = img[24:]
    return reassemble_images_to_pdf(
        [img], pages[0].page_sizes_pts, 55 if case == "compressed" else None
    )


def trial(svc, net, state, case):
    raw = fixture(svc, state, case)
    result = analyze(svc, net, state["run"], state["document"], raw)
    return result


def benchmark(svc, net, state, extended=False, progress=lambda x: None):
    from lab.run import estimate, signal

    refs = {}
    doc = state["document"]
    book = codebook(svc.settings, doc, IDS)
    aliases = {identity(book, k, "")["alias"]: k[-1] for k in IDS}
    original = render(fixture(svc, state, "original")).images[0]
    quality = []
    for letter, release in state["copies"].items():
        raw = svc.decryption.get_marked_pdf_bytes(release["session"])[0]
        image = render(raw).images
        refs[letter] = signal(image)
        _, y, _, _ = channel(raw, book)
        x = np.array(list(map(int, book["words"]["demo-" + letter])))
        quality.append(
            dict(
                copy=letter,
                psnr_db=compute_psnr(original, image[0]),
                ssim=compute_ssim(original,image[0]),
                decryption_ms=release["unwrap_ms"],
                storage_delta_bytes=len(raw)-len(fixture(svc,state,"original")),
                bit_errors=int((x != y).sum()),
                bits=len(y),
                bytes=len(raw),
                release_ms=release["release_ms"],
                commit_ms=release["commit_ms"],
            )
        )
    rows = {k: [] for k in ["A", "B", "C"]}
    scores = {"genuine": [], "innocent": []}
    for case in list(CASES)[: 9 if extended else 6]:
        progress(case)
        raw = fixture(svc, state, case)
        start = time.perf_counter()
        inv = svc.forensics.analyze_pdf(raw, case + ".pdf")
        a = (
            inv["associated_recipient_id"][-1:]
            if inv["outcome"] == "MATCHED_COPY"
            else ""
        )
        ta = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        b, err, gap = estimate(signal(render(raw).images), refs)
        tb = (time.perf_counter() - start) * 1000
        result = analyze(svc, net, state["run"], doc, raw)
        c = "".join(
            aliases[x["alias"]] for x in result["candidates"] if x["associated"]
        )
        truth = CASES[case]
        for x in result["candidates"]:
            scores["genuine" if aliases[x["alias"]] in truth else "innocent"].append(
                x["score"]
            )
        for method, guess, outcome, ms in [
            ("A", a, inv["outcome"], ta),
            ("B", b, "ESTIMATE" if b else "INCONCLUSIVE", tb),
            ("C", c, result["outcome"], result["duration_ms"]),
        ]:
            rows[method].append(
                dict(
                    case=case,
                    truth=truth,
                    selected=guess,
                    outcome=outcome,
                    ms=round(ms, 2),
                )
            )
    return dict(
        rows=rows,
        metrics={k: evaluate(v) for k, v in rows.items()},
        quality=quality,
        scores=scores,
        documents=1,
        calibration="EXPERIMENTAL – INSUFFICIENT CALIBRATION",
        simulation_trials=399,
    )


def advance(settings, net, run, n, case="pair", progress=lambda x: None):
    svc = isolated(settings, run)
    path = svc.settings.runtime_dir / "state.json"
    state = (
        json.loads(path.read_text())
        if path.exists()
        else dict(run=run, steps=[], copies={})
    )
    if n < len(state["steps"]):
        return state
    require(n == len(state["steps"]) and n < 11, "Finish earlier steps first")
    doc = state.get("document")

    def release(k):
        state["copies"][k] = issue(svc, net, run, doc, "demo-" + k, run + k)

    if n == 0:
        known = {x["recipient_id"] for x in svc.recipients.list_recipients()}
        for k in IDS:
            if k not in known:
                svc.recipients.register_recipient(
                    "Recipient " + k[-1], "Synthetic", k, True
                )
        info = dict(recipients=[x["name"] for x in svc.recipients.list_recipients()])
    elif n == 1:
        original = svc.settings.data_dir / "original.pdf"
        if not original.exists():
            original.write_bytes(synthetic(run))
        raw = original.read_bytes()
        start = time.perf_counter()
        d = svc.distribution.distribute_pdf(
            raw, "study.pdf", "Synthetic directive", IDS
        )
        state["document"] = d["document_id"]
        info = dict(
            document=d["document_id"],
            capsules=len(d["capsules"]),
            distribution_ms=round((time.perf_counter() - start) * 1000, 2),
            encryption_ms=d["encryption_ms"],
            ciphertext_bytes=d["ciphertext_size_bytes"],
        )
    elif n == 2:
        book = codebook(svc.settings, doc, IDS)
        info = dict(
            algorithm="Symmetric Tardos-style",
            commitments=[digest(v)[:12] for v in book["words"].values()],
            capacity=layout(
                render(fixture(svc, state, "original")).images, len(book["p"])
            ),
        )
    elif n == 3:
        release("A")
        info = dict(
            **state["copies"]["A"],
            validators=list(net.status(run)["blocks"][1]["certificate"]),
        )
    elif n == 4:
        for k in "BCDE":
            progress("Issuing copy " + k)
            release(k)
        info = dict(sessions=[x["session"] for x in state["copies"].values()])
    elif n == 5:
        require(case in CASES, "Unknown synthetic case")
        state["case"] = case
        info = dict(case=case, ground_truth=CASES[case] or "None")
    elif n == 6:
        state["analysis"] = trial(svc, net, state, state["case"])
        info = {
            k: state["analysis"][k]
            for k in ["marker", "recovered", "erased", "duration_ms"]
        }
    elif n == 7:
        info = dict(outcome=state["analysis"]["outcome"])
    elif n == 8:
        state["negative"] = trial(svc, net, state, "original")
        info = dict(
            control="Original unmarked PDF",
            outcome=state["negative"]["outcome"],
            marker=state["negative"]["marker"],
        )
    elif n == 9:
        status = net.status(run)
        broken = copy.deepcopy(status["blocks"])
        broken[-1]["header"]["root"] = "0" * 64
        try:
            verify(broken, run, net.keys, net.registry())
            failure = "Tampering undetected"
        except ValueError as exc:
            failure = str(exc)
        info = dict(
            blocks=len(broken) - 1,
            verification_ms=status["verification_ms"],
            quorum=status["quorum"],
            disposable_tamper_check=failure,
            chain_bytes=len(json.dumps(status["blocks"]).encode()),
        )
    else:
        state["benchmark"] = benchmark(svc, net, state, False, progress)
        info = dict(
            association=state["analysis"]["outcome"],
            control=state["negative"]["outcome"],
            verified_blocks=state["steps"][9]["blocks"],
            trials=len(state["benchmark"]["rows"]["C"]),
        )
    state["steps"].append(info)
    save(path, state)
    return state
