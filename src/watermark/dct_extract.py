"""Vectorized blind 8x8 block DCT-domain watermark extraction."""

import cv2
import numpy as np

from src.fingerprint.decoder import DecodedFingerprint, decode_fingerprint_payload
from src.services.errors import WatermarkError
from src.watermark.dct_embed import (
    COEFF_POS_A,
    COEFF_POS_B,
    DCT8_MATRIX,
    DCT8_MATRIX_T,
    check_image_capacity,
    select_active_blocks,
)
from src.watermark.error_correction import ENCODED_BITS, decode_payload_with_ecc


def extract_soft_scores_from_image(
    rgb_image: np.ndarray,
    total_bits: int = ENCODED_BITS,
) -> tuple[np.ndarray, np.ndarray]:
    """Extract accumulated differential DCT soft scores and hit counts per bit index."""
    h, w = rgb_image.shape[:2]
    bh = h // 8
    bw = w // 8
    n_blocks = bh * bw
    check_image_capacity(rgb_image, total_bits=total_bits)

    ycrcb = cv2.cvtColor(rgb_image, cv2.COLOR_RGB2YCrCb).astype(np.float32)
    y_work = ycrcb[: bh * 8, : bw * 8, 0]

    blocks = y_work.reshape(bh, 8, bw, 8).transpose(0, 2, 1, 3).reshape(n_blocks, 8, 8)
    active_perm = select_active_blocks(n_blocks, total_bits=total_bits)
    dct_active = DCT8_MATRIX @ blocks[active_perm] @ DCT8_MATRIX_T

    ra, ca = COEFF_POS_A
    rb, cb = COEFF_POS_B
    diffs = (dct_active[:, ra, ca] - dct_active[:, rb, cb]).astype(np.float64)

    bit_indices = np.arange(len(active_perm)) % total_bits
    sums = np.bincount(bit_indices, weights=diffs, minlength=total_bits).astype(np.float64)
    counts = np.bincount(bit_indices, minlength=total_bits).astype(np.int64)
    return sums, counts


def decode_from_soft_scores(sums: np.ndarray, counts: np.ndarray) -> tuple[DecodedFingerprint, np.ndarray, int]:
    """Decode Reed-Solomon ECC and fingerprint payload from aggregated DCT soft scores."""
    avg_scores = sums / np.maximum(counts, 1)
    bits = (avg_scores >= 0.0).astype(np.uint8)
    payload_bytes, ecc_errors = decode_payload_with_ecc(bits)
    decoded = decode_fingerprint_payload(payload_bytes)
    return decoded, bits, ecc_errors


def extract_fingerprint_from_images(
    images: list[np.ndarray],
) -> tuple[DecodedFingerprint, np.ndarray, int]:
    """Aggregate soft DCT scores across pages (with scale normalization fallback) and decode payload."""
    if not images:
        raise WatermarkError("No page images available for watermark extraction.")

    # Attempt 1: Native 150-DPI dimensions aggregated across all pages.
    try:
        total_sums = np.zeros(ENCODED_BITS, dtype=np.float64)
        total_counts = np.zeros(ENCODED_BITS, dtype=np.int64)
        for img in images:
            s, c = extract_soft_scores_from_image(img, ENCODED_BITS)
            total_sums += s
            total_counts += c
        return decode_from_soft_scores(total_sums, total_counts)
    except WatermarkError:
        pass

    # Attempt 2: Individual pages in case one page was damaged.
    for img in images:
        try:
            s, c = extract_soft_scores_from_image(img, ENCODED_BITS)
            return decode_from_soft_scores(s, c)
        except WatermarkError:
            continue

    # Attempt 3: Scale normalization fallback for resized documents.
    for target_w, target_h in _candidate_target_sizes(images[0]):
        try:
            total_sums = np.zeros(ENCODED_BITS, dtype=np.float64)
            total_counts = np.zeros(ENCODED_BITS, dtype=np.int64)
            for img in images:
                resized = cv2.resize(img, (target_w, target_h), interpolation=cv2.INTER_CUBIC)
                s, c = extract_soft_scores_from_image(resized, ENCODED_BITS)
                total_sums += s
                total_counts += c
            return decode_from_soft_scores(total_sums, total_counts)
        except WatermarkError:
            continue

    raise WatermarkError("Unable to extract valid watermark fingerprint from document pages.")


def _candidate_target_sizes(sample_img: np.ndarray) -> list[tuple[int, int]]:
    h, w = sample_img.shape[:2]
    aspect = h / max(w, 1)
    candidates: list[tuple[int, int]] = []
    for base_w, base_h in ((1240, 1754), (1275, 1650)):
        if abs((base_h / base_w) - aspect) < 0.08:
            candidates.append((base_w, base_h))
    for scale in (1.0 / 0.75, 1.0 / 0.5, 1.0 / 0.8, 0.75, 1.5, 2.0):
        cw = max(128, int(round(w * scale)))
        ch = max(128, int(round(h * scale)))
        if (cw, ch) not in candidates:
            candidates.append((cw, ch))
    return candidates
