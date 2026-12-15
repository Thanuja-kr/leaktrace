"""Reproducible benchmarking, robustness, and 20-trial end-to-end evaluation (Phase 17)."""

import csv
from datetime import datetime, timezone
from importlib.metadata import version as pkg_version
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import time
from typing import Any

import numpy as np

from attacks.distortions import (
    apply_gaussian_blur,
    apply_gaussian_noise,
    apply_jpeg_recompression,
    apply_print_scan_simulation,
    apply_resize_attack,
)
from src.crypto.capsules import create_key_capsule, unwrap_key_capsule
from src.crypto.envelope import decrypt_document, encrypt_document
from src.crypto.key_manager import LocalKeyStore
from src.crypto.pqc import (
    dsa_sign,
    dsa_verify,
    generate_dsa_keypair,
    generate_kem_keypair,
    kem_decapsulate,
    kem_encapsulate,
)
from src.fingerprint.generator import generate_session_fingerprint
from src.ledger.coordinator import LedgerCoordinator
from src.services.config import clear_settings_cache, get_settings
from src.services.database import Database
from src.services.decryption import DecryptionService
from src.services.demo import generate_demo_directive_pdf
from src.services.distribution import DistributionService
from src.services.errors import WatermarkError
from src.services.evidence import verify_using_local_trust_store
from src.services.forensics import ForensicAnalyzerService
from src.services.receipts import build_canonical_receipt, decode_public_key_b64, sign_receipt
from src.services.recipients import RecipientService
from src.watermark.dct_extract import extract_soft_scores_from_image
from src.watermark.error_correction import ENCODED_BITS, encode_payload_with_ecc
from src.watermark.pdf_pipeline import embed_watermark_into_pdf, extract_watermark_from_pdf
from src.watermark.render import render_pdf_to_images

RANDOM_SEED = 20261210


def _git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "uncommitted"
    except Exception:
        return "uncommitted"


def _dependency_versions() -> dict[str, str]:
    pkgs = [
        "fastapi",
        "pydantic",
        "cryptography",
        "pqcrypto",
        "pymupdf",
        "numpy",
        "opencv-python",
        "pillow",
        "reedsolo",
        "reportlab",
    ]
    versions: dict[str, str] = {}
    for p in pkgs:
        try:
            versions[p] = pkg_version(p)
        except Exception:
            versions[p] = "not-installed"
    return versions


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_benchmarks(output_dir: Path | None = None, num_trials: int = 20) -> dict[str, Any]:
    """Execute reproducible timing, scaling, robustness, and N-trial E2E benchmarks."""
    settings = get_settings()
    bench_dir = output_dir or settings.benchmarks_dir
    bench_dir.mkdir(parents=True, exist_ok=True)

    sample_pdf = generate_demo_directive_pdf()
    doc_id = "doc-bench-01"

    # 1. AES-256-GCM encryption & decryption timing
    t0 = time.perf_counter()
    envelope, cek = encrypt_document(sample_pdf, document_id=doc_id)
    aes_enc_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    _ = decrypt_document(
        envelope.ciphertext,
        envelope.nonce,
        cek,
        envelope.aad,
        expected_plaintext_sha256=envelope.plaintext_sha256,
    )
    aes_dec_ms = (time.perf_counter() - t0) * 1000.0

    # 2. ML-KEM-768 and ML-DSA-65 timing
    kem_kp = generate_kem_keypair()
    t0 = time.perf_counter()
    kem_ct, ss_enc = kem_encapsulate(kem_kp.public_key)
    ss_dec = kem_decapsulate(kem_kp.secret_key, kem_ct)
    assert ss_enc == ss_dec
    mlkem_ms = (time.perf_counter() - t0) * 1000.0

    dsa_kp = generate_dsa_keypair()
    msg = b"LeakTrace benchmark canonical payload"
    t0 = time.perf_counter()
    sig = dsa_sign(dsa_kp.secret_key, msg)
    mldsa_sign_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    dsa_verify(dsa_kp.public_key, msg, sig)
    mldsa_verify_ms = (time.perf_counter() - t0) * 1000.0

    # 3. Watermark embedding & extraction timing
    fp = generate_session_fingerprint(doc_id, "sess-bench-01")
    embed_res = embed_watermark_into_pdf(sample_pdf, fp.payload)
    extract_res = extract_watermark_from_pdf(embed_res.marked_pdf_bytes)
    assert extract_res.decoded.fingerprint_id == fp.fingerprint_id

    # 4. Ciphertext & capsule scaling across multiple recipient counts
    scaling_rows: list[dict[str, Any]] = []
    for n_rec in (1, 3, 5, 10):
        rec_kps = [generate_kem_keypair() for _ in range(n_rec)]
        t_start = time.perf_counter()
        env, iter_cek = encrypt_document(sample_pdf, document_id=f"doc-scale-{n_rec}")
        caps = [
            create_key_capsule(
                cek=iter_cek,
                recipient_kem_public_key=kp.public_key,
                recipient_id=f"rec-{idx}",
                document_id=f"doc-scale-{n_rec}",
                kem_key_id=kp.key_id,
            )
            for idx, kp in enumerate(rec_kps)
        ]
        # Verify one unwrap cleanly
        _ = unwrap_key_capsule(caps[0], rec_kps[0].secret_key, "rec-0", f"doc-scale-{n_rec}")
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        total_cap_bytes = sum(len(c.kem_ciphertext) + len(c.wrap_nonce) + len(c.wrapped_cek) for c in caps)
        scaling_rows.append(
            {
                "recipient_count": n_rec,
                "plaintext_size_bytes": len(sample_pdf),
                "ciphertext_size_bytes": len(env.ciphertext),
                "total_capsule_bytes": total_cap_bytes,
                "per_capsule_bytes": total_cap_bytes // n_rec,
                "encrypt_latency_ms": round(elapsed_ms, 2),
            }
        )

    # 5. Watermark robustness evaluations
    expected_bits = encode_payload_with_ecc(fp.payload)
    transforms: list[tuple[str, Any]] = [
        ("Baseline (Lossless PDF)", lambda b: (b, embed_res.mean_psnr_db, embed_res.mean_ssim)),
        ("JPEG Quality 85", lambda b: apply_jpeg_recompression(b, 85)),
        ("JPEG Quality 70", lambda b: apply_jpeg_recompression(b, 70)),
        ("JPEG Quality 50", lambda b: apply_jpeg_recompression(b, 50)),
        ("Resize 0.75x", lambda b: apply_resize_attack(b, 0.75)),
        ("Resize 0.50x", lambda b: apply_resize_attack(b, 0.50)),
        ("Gaussian Noise sigma=4.0", lambda b: apply_gaussian_noise(b, 4.0, seed=RANDOM_SEED)),
        ("Gaussian Noise sigma=8.0", lambda b: apply_gaussian_noise(b, 8.0, seed=RANDOM_SEED)),
        ("Gaussian Blur 3x3 sigma=0.6", lambda b: apply_gaussian_blur(b, 3, 0.6)),
        ("Print-Scan Simulation", lambda b: apply_print_scan_simulation(b, seed=RANDOM_SEED)),
    ]

    robustness_rows: list[dict[str, Any]] = []
    for label, fn in transforms:
        attacked_pdf, psnr_db, ssim_val = fn(embed_res.marked_pdf_bytes)
        t_ext = time.perf_counter()
        extracted_ok = False
        ber_val = 1.0
        try:
            ext = extract_watermark_from_pdf(attacked_pdf)
            extracted_ok = ext.decoded.fingerprint_id == fp.fingerprint_id
            ber_val = float(np.mean(ext.extracted_bits != expected_bits))
        except WatermarkError:
            extracted_ok = False
        ext_ms = (time.perf_counter() - t_ext) * 1000.0
        robustness_rows.append(
            {
                "transformation": label,
                "extracted": extracted_ok,
                "ber": round(ber_val, 4),
                "psnr_db": round(psnr_db, 2),
                "ssim": round(ssim_val, 4),
                "file_size_bytes": len(attacked_pdf),
                "extract_latency_ms": round(ext_ms, 2),
            }
        )

    # 6. 20 End-to-End synthetic trials in isolated temp workspace
    trial_rows: list[dict[str, Any]] = []
    ledger_commit_times: list[float] = []
    forensic_times: list[float] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        db = Database(tmp_path / "leaktrace.db")
        db.initialize()
        ks = LocalKeyStore(tmp_path / "keys")
        rec_svc = RecipientService(db, ks)
        demos = rec_svc.ensure_demo_recipients()
        demo_ids = [r["recipient_id"] for r in demos]

        # Build isolated settings object
        from dataclasses import replace

        iso_settings = replace(
            settings,
            project_root=tmp_path,
            runtime_dir=tmp_path / "runtime",
            data_dir=tmp_path / "data",
            results_dir=tmp_path / "results",
            db_path=tmp_path / "leaktrace.db",
            keys_dir=tmp_path / "keys",
            packages_dir=tmp_path / "packages",
            marked_dir=tmp_path / "marked",
            ledger_dir=tmp_path / "ledger",
            reports_dir=tmp_path / "reports",
            benchmarks_dir=tmp_path / "benchmarks",
        )
        iso_settings.ensure_directories()
        ledger = LedgerCoordinator(iso_settings.ledger_dir, ks, threshold=2)
        dist_svc = DistributionService(db, iso_settings, rec_svc)
        from src.services.sessions import SessionManager

        sess_mgr = SessionManager(db)
        dec_svc = DecryptionService(db, iso_settings, ks, rec_svc, dist_svc, sess_mgr, ledger)
        for_svc = ForensicAnalyzerService(db, iso_settings, ks, ledger)

        dist_doc = dist_svc.distribute_pdf(
            pdf_bytes=sample_pdf,
            original_filename="LeakTrace_Demo_Directive.pdf",
            title="Benchmark Synthetic Trial Document",
            recipient_ids=demo_ids,
        )

        # Measure standalone ledger commit latency once cleanly
        alice = rec_svc.get_recipient("recipient-a")
        alice_sk = ks.load_recipient_dsa_secret_key("recipient-a")
        alice_pk = decode_public_key_b64(alice["dsa_public_key_b64"])
        bench_sess = sess_mgr.create_session(dist_doc["document_id"], "recipient-a", "fp-bench", "fp1:bench")
        bench_rec = build_canonical_receipt(
            document_id=dist_doc["document_id"],
            document_hash=dist_doc["plaintext_sha256"],
            recipient_id="recipient-a",
            recipient_public_key_id=alice["dsa_key_id"],
            session_id=bench_sess["session_id"],
            fingerprint_commitment="fp1:bench",
        )
        bench_sig = sign_receipt(bench_rec, alice_sk)
        t_lc = time.perf_counter()
        ledger.commit_receipt(bench_rec, alice_pk, bench_sig, alice["dsa_key_id"])
        ledger_commit_times.append((time.perf_counter() - t_lc) * 1000.0)

        for trial_idx in range(1, num_trials + 1):
            rec_id = demo_ids[(trial_idx - 1) % len(demo_ids)]
            t_trial = time.perf_counter()
            passed = False
            outcome = "ERROR"
            ver_status = "ERROR"
            psnr_v = 0.0
            ber_v = 1.0
            try:
                sess = dec_svc.execute_decryption_session(dist_doc["document_id"], rec_id)
                marked_bytes, marked_name = dec_svc.get_marked_pdf_bytes(sess["session_id"])
                inv = for_svc.analyze_pdf(marked_bytes, marked_name)
                ver = verify_using_local_trust_store(
                    inv["evidence_package"], ks, analyzed_pdf_bytes=marked_bytes, quorum_threshold=2
                )
                outcome = inv["outcome"]
                ver_status = ver["final_status"]
                psnr_v = float(sess["watermark_psnr"] or 0.0)
                ber_v = float(sess["watermark_ber"] or 0.0)
                forensic_times.append(float(inv["analysis_latency_ms"] or 0.0))
                passed = (
                    outcome == "MATCHED_COPY"
                    and inv["associated_recipient_id"] == rec_id
                    and inv["decryption_session_id"] == sess["session_id"]
                    and ver["final_status"] == "VERIFIED_WITH_FILE"
                )
            except Exception as exc:
                outcome = f"EXCEPTION:{type(exc).__name__}"
            trial_rows.append(
                {
                    "trial": trial_idx,
                    "recipient_id": rec_id,
                    "passed": passed,
                    "outcome": outcome,
                    "verifier_status": ver_status,
                    "psnr_db": round(psnr_v, 2),
                    "ber": round(ber_v, 4),
                    "trial_latency_ms": round((time.perf_counter() - t_trial) * 1000.0, 2),
                }
            )

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "git_commit": _git_commit(),
        "random_seed": RANDOM_SEED,
        "dependencies": _dependency_versions(),
        "aes_encrypt_ms": round(aes_enc_ms, 2),
        "aes_decrypt_ms": round(aes_dec_ms, 2),
        "mlkem_total_ms": round(mlkem_ms, 2),
        "mldsa_total_ms": round(mldsa_sign_ms + mldsa_verify_ms, 2),
        "mldsa_sign_ms": round(mldsa_sign_ms, 2),
        "mldsa_verify_ms": round(mldsa_verify_ms, 2),
        "watermark_embed_ms": round(embed_res.embed_latency_ms, 2),
        "watermark_extract_ms": round(extract_res.extract_latency_ms, 2),
        "ledger_commit_ms": round(float(np.mean(ledger_commit_times)), 2),
        "forensic_analysis_ms": round(float(np.mean(forensic_times)), 2) if forensic_times else None,
        "baseline_psnr_db": round(embed_res.mean_psnr_db, 2),
        "baseline_ssim": round(embed_res.mean_ssim, 4),
        "trials_total": len(trial_rows),
        "trials_passed": sum(1 for t in trial_rows if t["passed"]),
        "trials_failed": sum(1 for t in trial_rows if not t["passed"]),
    }

    (bench_dir / "benchmark_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    _write_csv(
        bench_dir / "watermark_robustness.csv",
        ["transformation", "extracted", "ber", "psnr_db", "ssim", "file_size_bytes", "extract_latency_ms"],
        robustness_rows,
    )
    _write_csv(
        bench_dir / "ciphertext_scaling.csv",
        ["recipient_count", "plaintext_size_bytes", "ciphertext_size_bytes", "total_capsule_bytes", "per_capsule_bytes", "encrypt_latency_ms"],
        scaling_rows,
    )
    _write_csv(
        bench_dir / "e2e_trials.csv",
        ["trial", "recipient_id", "passed", "outcome", "verifier_status", "psnr_db", "ber", "trial_latency_ms"],
        trial_rows,
    )
    clear_settings_cache()
    return {
        "summary": summary,
        "robustness": robustness_rows,
        "scaling": scaling_rows,
        "trials": trial_rows,
    }


if __name__ == "__main__":
    result = run_benchmarks()
    print(json.dumps(result["summary"], indent=2))
