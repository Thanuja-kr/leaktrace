"""End-to-end PDF watermark embedding and extraction pipeline (Phase 8)."""

from dataclasses import dataclass
import time

import numpy as np

from src.fingerprint.decoder import DecodedFingerprint
from src.watermark.dct_embed import embed_bits_in_image
from src.watermark.dct_extract import extract_fingerprint_from_images
from src.watermark.error_correction import encode_payload_with_ecc
from src.watermark.render import reassemble_images_to_pdf, render_pdf_to_images


@dataclass(frozen=True)
class WatermarkEmbedResult:
    """Output marked PDF bytes and measured quality/latency metrics."""

    marked_pdf_bytes: bytes
    page_count: int
    mean_psnr_db: float
    mean_ssim: float
    bit_error_rate: float
    embed_latency_ms: float


@dataclass(frozen=True)
class WatermarkExtractResult:
    """Blind extraction output and latency measurements."""

    decoded: DecodedFingerprint
    extracted_bits: np.ndarray
    ecc_errors_corrected: int
    page_count: int
    extract_latency_ms: float


def embed_watermark_into_pdf(
    pdf_bytes: bytes,
    fingerprint_payload: bytes,
    jpeg_quality: int | None = None,
) -> WatermarkEmbedResult:
    """Render PDF pages, embed RS-protected DCT watermark, verify roundtrip BER, and reassemble PDF."""
    t0 = time.perf_counter()
    rendered = render_pdf_to_images(pdf_bytes)
    expected_bits = encode_payload_with_ecc(fingerprint_payload)

    marked_images: list[np.ndarray] = []
    psnr_list: list[float] = []
    ssim_list: list[float] = []

    for img in rendered.images:
        marked_img, metrics = embed_bits_in_image(img, expected_bits)
        marked_images.append(marked_img)
        psnr_list.append(metrics.psnr_db)
        ssim_list.append(metrics.ssim)

    marked_pdf = reassemble_images_to_pdf(
        images=marked_images,
        page_sizes_pts=rendered.page_sizes_pts,
        jpeg_quality=jpeg_quality,
    )

    # Measure immediate roundtrip extraction BER on generated marked PDF.
    verify_rendered = render_pdf_to_images(marked_pdf)
    _, extracted_bits, _ = extract_fingerprint_from_images(verify_rendered.images)
    ber = float(np.mean(extracted_bits != expected_bits))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return WatermarkEmbedResult(
        marked_pdf_bytes=marked_pdf,
        page_count=len(marked_images),
        mean_psnr_db=float(np.mean(psnr_list)),
        mean_ssim=float(np.mean(ssim_list)),
        bit_error_rate=ber,
        embed_latency_ms=elapsed_ms,
    )


def extract_watermark_from_pdf(pdf_bytes: bytes) -> WatermarkExtractResult:
    """Extract and decode embedded fingerprint from a PDF without requiring the unmarked original."""
    t0 = time.perf_counter()
    rendered = render_pdf_to_images(pdf_bytes)
    decoded, extracted_bits, ecc_errors = extract_fingerprint_from_images(rendered.images)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return WatermarkExtractResult(
        decoded=decoded,
        extracted_bits=extracted_bits,
        ecc_errors_corrected=ecc_errors,
        page_count=len(rendered.images),
        extract_latency_ms=elapsed_ms,
    )
