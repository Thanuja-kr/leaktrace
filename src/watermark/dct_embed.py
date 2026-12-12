"""Vectorized blind 8x8 block DCT-domain watermark embedding in luminance (YCrCb)."""

from dataclasses import dataclass
import hashlib

import cv2
import numpy as np

from src.services.errors import WatermarkError
from src.watermark.error_correction import ENCODED_BITS

WATERMARK_DELTA = 16.0
MIN_BLOCKS_PER_BIT = 8
MIN_REQUIRED_BLOCKS = ENCODED_BITS * MIN_BLOCKS_PER_BIT
BLOCK_STRIDE_DIVISOR = 3  # Embed across 1/3 of blocks (~44 reps/bit/page) for PSNR > 40 dB
COEFF_POS_A = (2, 1)
COEFF_POS_B = (1, 2)


def _build_dct8_matrix() -> np.ndarray:
    """Construct the exact 8x8 orthonormal 1D DCT-II transform matrix."""
    n = np.arange(8, dtype=np.float32)
    k = n[:, None]
    mat = np.cos((np.pi * (2.0 * n[None, :] + 1.0) * k) / 16.0)
    mat[0, :] *= np.sqrt(1.0 / 8.0)
    mat[1:, :] *= np.sqrt(2.0 / 8.0)
    return mat.astype(np.float32)


DCT8_MATRIX = _build_dct8_matrix()
DCT8_MATRIX_T = DCT8_MATRIX.T.copy()


@dataclass(frozen=True)
class EmbedMetrics:
    """Measured visual quality and capacity statistics from embedding."""

    psnr_db: float
    ssim: float
    blocks_used: int
    repetitions_per_bit: float


def deterministic_block_permutation(num_blocks: int) -> np.ndarray:
    """Return a deterministic pseudorandom permutation of block indices for spreading bits."""
    seed = int.from_bytes(hashlib.sha256(b"LeakTrace:DCTSchedule:v1").digest()[:8], "big")
    rng = np.random.default_rng(seed)
    return rng.permutation(num_blocks)


def select_active_blocks(num_blocks: int, total_bits: int = ENCODED_BITS) -> np.ndarray:
    """Select deterministic sparse subset of blocks preserving capacity and >40 dB PSNR."""
    perm = deterministic_block_permutation(num_blocks)
    target = max(num_blocks // BLOCK_STRIDE_DIVISOR, total_bits * MIN_BLOCKS_PER_BIT)
    target = min(target, num_blocks)
    return perm[:target]


def compute_psnr(original: np.ndarray, modified: np.ndarray) -> float:
    """Compute Peak Signal-to-Noise Ratio (dB) between two uint8 RGB images."""
    orig_f = original.astype(np.float64)
    mod_f = modified.astype(np.float64)
    mse = float(np.mean((orig_f - mod_f) ** 2))
    if mse <= 1e-12:
        return 99.0
    return float(20.0 * np.log10(255.0 / np.sqrt(mse)))


def compute_ssim(original: np.ndarray, modified: np.ndarray) -> float:
    """Compute luminance-domain SSIM without requiring external scikit-image dependency."""
    y1 = cv2.cvtColor(original, cv2.COLOR_RGB2YCrCb)[:, :, 0].astype(np.float64)
    y2 = cv2.cvtColor(modified, cv2.COLOR_RGB2YCrCb)[:, :, 0].astype(np.float64)
    c1 = (0.01 * 255.0) ** 2
    c2 = (0.03 * 255.0) ** 2

    mu1 = cv2.GaussianBlur(y1, (11, 11), 1.5)
    mu2 = cv2.GaussianBlur(y2, (11, 11), 1.5)
    mu1_sq = mu1 * mu1
    mu2_sq = mu2 * mu2
    mu1_mu2 = mu1 * mu2

    sigma1_sq = cv2.GaussianBlur(y1 * y1, (11, 11), 1.5) - mu1_sq
    sigma2_sq = cv2.GaussianBlur(y2 * y2, (11, 11), 1.5) - mu2_sq
    sigma12 = cv2.GaussianBlur(y1 * y2, (11, 11), 1.5) - mu1_mu2

    numerator = (2.0 * mu1_mu2 + c1) * (2.0 * sigma12 + c2)
    denominator = (mu1_sq + mu2_sq + c1) * (sigma1_sq + sigma2_sq + c2)
    ssim_map = numerator / (denominator + 1e-12)
    return float(np.mean(ssim_map))


def check_image_capacity(image: np.ndarray, total_bits: int = ENCODED_BITS) -> int:
    """Verify that the image contains enough 8x8 blocks to reliably spread the payload."""
    h, w = image.shape[:2]
    n_blocks = (h // 8) * (w // 8)
    if n_blocks < total_bits * MIN_BLOCKS_PER_BIT:
        raise WatermarkError(
            f"Page resolution {w}x{h} ({n_blocks} blocks) is below minimum capacity ({total_bits * MIN_BLOCKS_PER_BIT} blocks)."
        )
    return n_blocks


def embed_bits_in_image(
    rgb_image: np.ndarray,
    bits: np.ndarray,
    delta: float = WATERMARK_DELTA,
) -> tuple[np.ndarray, EmbedMetrics]:
    """Embed a binary bit vector across 8x8 DCT blocks of the Y channel in YCrCb space."""
    if rgb_image.ndim != 3 or rgb_image.shape[2] != 3:
        raise WatermarkError("Expected an RGB image array for DCT watermark embedding.")

    total_bits = len(bits)
    h, w, _ = rgb_image.shape
    bh = h // 8
    bw = w // 8
    n_blocks = bh * bw
    check_image_capacity(rgb_image, total_bits=total_bits)

    ycrcb = cv2.cvtColor(rgb_image, cv2.COLOR_RGB2YCrCb).astype(np.float32)
    y_channel = ycrcb[:, :, 0].copy()

    y_work = y_channel[: bh * 8, : bw * 8].copy()

    # Reshape into (n_blocks, 8, 8); only pre-clamp active sparse blocks to keep
    # background pixels untouched and achieve PSNR > 40 dB alongside JPEG resilience.
    blocks = y_work.reshape(bh, 8, bw, 8).transpose(0, 2, 1, 3).reshape(n_blocks, 8, 8)
    active_perm = select_active_blocks(n_blocks, total_bits=total_bits)
    active_blocks = np.clip(blocks[active_perm], 2.5, 252.5)
    dct_active = DCT8_MATRIX @ active_blocks @ DCT8_MATRIX_T

    bit_assignments = bits[np.arange(len(active_perm)) % total_bits]
    ra, ca = COEFF_POS_A
    rb, cb = COEFF_POS_B
    c_a = dct_active[:, ra, ca]
    c_b = dct_active[:, rb, cb]
    diff = c_a - c_b

    mask_one = (bit_assignments == 1) & (diff < delta)
    shift_one = np.where(mask_one, (delta - diff) * 0.5, 0.0)

    mask_zero = (bit_assignments == 0) & (diff > -delta)
    shift_zero = np.where(mask_zero, (diff + delta) * 0.5, 0.0)

    net_shift = shift_one - shift_zero
    dct_active[:, ra, ca] = c_a + net_shift
    dct_active[:, rb, cb] = c_b - net_shift

    blocks[active_perm] = DCT8_MATRIX_T @ dct_active @ DCT8_MATRIX
    y_work = blocks.reshape(bh, bw, 8, 8).transpose(0, 2, 1, 3).reshape(bh * 8, bw * 8)

    y_channel[: bh * 8, : bw * 8] = np.clip(np.round(y_work), 0.0, 255.0)
    ycrcb[:, :, 0] = y_channel
    marked_rgb = cv2.cvtColor(np.clip(np.round(ycrcb), 0, 255).astype(np.uint8), cv2.COLOR_YCrCb2RGB)

    psnr_db = compute_psnr(rgb_image, marked_rgb)
    ssim_val = compute_ssim(rgb_image, marked_rgb)
    return marked_rgb, EmbedMetrics(
        psnr_db=psnr_db,
        ssim=ssim_val,
        blocks_used=len(active_perm),
        repetitions_per_bit=len(active_perm) / float(total_bits),
    )
