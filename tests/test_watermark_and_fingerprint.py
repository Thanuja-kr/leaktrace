"""Tests for Phase 7 (Fingerprinting) and Phase 8 (DCT PDF Watermarking)."""

import io

import cv2
import numpy as np
from PIL import Image
import pymupdf
import pytest

from attacks.distortions import (
    apply_gaussian_blur,
    apply_gaussian_noise,
    apply_jpeg_recompression,
    apply_print_scan_simulation,
    apply_resize_attack,
)
from src.fingerprint.decoder import decode_fingerprint_payload, verify_fingerprint_binding
from src.fingerprint.generator import generate_session_fingerprint
from src.services.demo import generate_demo_directive_pdf
from src.services.errors import ValidationError, WatermarkError
from src.watermark.error_correction import decode_payload_with_ecc, encode_payload_with_ecc
from src.watermark.pdf_pipeline import embed_watermark_into_pdf, extract_watermark_from_pdf
from src.watermark.render import reassemble_images_to_pdf, render_pdf_to_images


def _build_synthetic_pdf(pages: int = 2) -> bytes:
    doc = pymupdf.open()
    for p in range(pages):
        page = doc.new_page(width=595, height=842)
        page.insert_text(
            (54, 72),
            f"SYNTHETIC TEST DOCUMENT - PAGE {p + 1}\n"
            "LeakTrace Offline Post-Quantum Forensic Attribution Evaluation.\n"
            "This document is generated strictly for academic testing.",
            fontsize=13,
        )
        page.draw_rect(pymupdf.Rect(54, 160, 540, 320), color=(0.1, 0.3, 0.5), width=1.5)
        for line in range(12):
            page.insert_text(
                (64, 360 + line * 22),
                f"Section {p + 1}.{line + 1}: Controlled dissemination baseline text line for DCT test.",
                fontsize=10,
            )
    data = doc.tobytes()
    doc.close()
    return data


def test_session_fingerprint_uniqueness_and_binding() -> None:
    """Repeated decryptions produce unique fingerprints bound to document and session."""
    fp1 = generate_session_fingerprint("doc-100", "sess-aaa")
    fp2 = generate_session_fingerprint("doc-100", "sess-bbb")
    fp3 = generate_session_fingerprint("doc-100", "sess-aaa")

    assert fp1.fingerprint_id != fp2.fingerprint_id
    assert fp1.fingerprint_id != fp3.fingerprint_id
    assert fp1.commitment_hex != fp2.commitment_hex

    decoded = decode_fingerprint_payload(fp1.payload)
    assert decoded.fingerprint_id == fp1.fingerprint_id
    assert verify_fingerprint_binding(decoded, "doc-100", "sess-aaa", fp1.commitment_hex) is True
    assert verify_fingerprint_binding(decoded, "doc-100", "sess-bbb", fp1.commitment_hex) is False
    assert verify_fingerprint_binding(decoded, "doc-999", "sess-aaa", fp1.commitment_hex) is False


def test_multipage_pdf_watermark_embed_and_blind_extract() -> None:
    """Embed and blindly extract watermark across multi-page synthetic PDF with high PSNR."""
    pdf_bytes = _build_synthetic_pdf(pages=2)
    fp = generate_session_fingerprint("doc-wm-1", "sess-wm-1")

    embed_res = embed_watermark_into_pdf(pdf_bytes, fp.payload)
    assert embed_res.page_count == 2
    assert embed_res.mean_psnr_db > 38.0
    assert embed_res.mean_ssim > 0.97
    assert embed_res.bit_error_rate == 0.0

    extract_res = extract_watermark_from_pdf(embed_res.marked_pdf_bytes)
    assert extract_res.decoded.fingerprint_id == fp.fingerprint_id
    assert verify_fingerprint_binding(
        extract_res.decoded, "doc-wm-1", "sess-wm-1", fp.commitment_hex
    ) is True


def test_unmarked_and_invalid_pdfs_rejected_or_inconclusive() -> None:
    """Unmarked PDF fails extraction cleanly; non-PDF bytes fail validation."""
    unmarked = _build_synthetic_pdf(pages=1)
    with pytest.raises(WatermarkError):
        extract_watermark_from_pdf(unmarked)

    with pytest.raises(ValidationError):
        embed_watermark_into_pdf(b"not a pdf file", b"\x00" * 16)


def test_watermark_survives_jpeg_resize_and_moderate_noise() -> None:
    """Watermark survives JPEG-70 recompression, 0.75x resizing, and moderate Gaussian noise."""
    pdf_bytes = _build_synthetic_pdf(pages=1)
    fp = generate_session_fingerprint("doc-rob", "sess-rob")
    embed_res = embed_watermark_into_pdf(pdf_bytes, fp.payload)

    rendered = render_pdf_to_images(embed_res.marked_pdf_bytes)
    marked_img = rendered.images[0]

    # 1. JPEG quality 70 recompression inside PDF
    buf = io.BytesIO()
    Image.fromarray(marked_img).save(buf, format="JPEG", quality=70)
    jpeg_img = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
    jpeg_pdf = reassemble_images_to_pdf([jpeg_img], rendered.page_sizes_pts, jpeg_quality=70)
    ext_jpeg = extract_watermark_from_pdf(jpeg_pdf)
    assert ext_jpeg.decoded.fingerprint_id == fp.fingerprint_id

    # 2. 0.75x resize with scaled PDF page size
    h, w = marked_img.shape[:2]
    resized_img = cv2.resize(marked_img, (int(w * 0.75), int(h * 0.75)), interpolation=cv2.INTER_AREA)
    scaled_pts = [(rendered.page_sizes_pts[0][0] * 0.75, rendered.page_sizes_pts[0][1] * 0.75)]
    resized_pdf = reassemble_images_to_pdf([resized_img], scaled_pts)
    ext_resize = extract_watermark_from_pdf(resized_pdf)
    assert ext_resize.decoded.fingerprint_id == fp.fingerprint_id

    # 3. Moderate Gaussian noise (sigma=4.0)
    rng = np.random.default_rng(42)
    noisy = np.clip(marked_img.astype(np.float32) + rng.normal(0.0, 4.0, marked_img.shape), 0, 255).astype(np.uint8)
    noisy_pdf = reassemble_images_to_pdf([noisy], rendered.page_sizes_pts)
    ext_noise = extract_watermark_from_pdf(noisy_pdf)
    assert ext_noise.decoded.fingerprint_id == fp.fingerprint_id


def test_reed_solomon_error_correction_bounds() -> None:
    """RS(32,16) corrects up to 8 corrupted bytes and rejects >= 9 corrupted bytes."""
    fp = generate_session_fingerprint("doc-rs", "sess-rs")
    bits = encode_payload_with_ecc(fp.payload)
    assert len(bits) == 256

    packed = np.packbits(bits)
    # Corrupt exactly 8 distinct bytes -> RS(32,16) must recover exact payload
    corrupted_8 = packed.copy()
    for idx in range(0, 16, 2):
        corrupted_8[idx] ^= 0xFF
    decoded_bytes, corrected = decode_payload_with_ecc(np.unpackbits(corrupted_8))
    assert decoded_bytes == fp.payload
    assert corrected == 8

    # Corrupt 9 distinct bytes -> exceeds t=8 correction capacity -> must fail cleanly
    corrupted_9 = corrupted_8.copy()
    corrupted_9[18] ^= 0xFF
    with pytest.raises(WatermarkError):
        decode_payload_with_ecc(np.unpackbits(corrupted_9))


def test_watermark_survives_extended_distortions_and_reports_crop_limitation() -> None:
    """Verify extraction under JPEG-50, 0.50x resize, blur, noise sigma=8, print-scan; crop fails cleanly."""
    pdf_bytes = generate_demo_directive_pdf()
    fp = generate_session_fingerprint("doc-ext-dist", "sess-ext-dist")
    marked_pdf = embed_watermark_into_pdf(pdf_bytes, fp.payload).marked_pdf_bytes

    for label, fn in (
        ("jpeg50", lambda b: apply_jpeg_recompression(b, 50)[0]),
        ("resize050", lambda b: apply_resize_attack(b, 0.50)[0]),
        ("noise8", lambda b: apply_gaussian_noise(b, 8.0, seed=2026)[0]),
        ("blur3x3", lambda b: apply_gaussian_blur(b, 3, 0.6)[0]),
        ("print_scan", lambda b: apply_print_scan_simulation(b, seed=2026)[0]),
    ):
        attacked_pdf = fn(marked_pdf)
        ext = extract_watermark_from_pdf(attacked_pdf)
        assert ext.decoded.fingerprint_id == fp.fingerprint_id, f"Failed distortion {label}"

    # Documented limitation: geometric cropping shifts the 8x8 block grid and fails cleanly
    rendered = render_pdf_to_images(marked_pdf)
    img = rendered.images[0]
    h, w = img.shape[:2]
    dy, dx = int(h * 0.05), int(w * 0.05)
    cropped = img[dy : h - dy, dx : w - dx]
    cropped_pdf = reassemble_images_to_pdf(
        [cropped], [(rendered.page_sizes_pts[0][0] * 0.9, rendered.page_sizes_pts[0][1] * 0.9)]
    )
    with pytest.raises(WatermarkError):
        extract_watermark_from_pdf(cropped_pdf)
