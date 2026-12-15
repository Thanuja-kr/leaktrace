"""Controlled image/PDF distortion attacks for watermark robustness evaluation (Phase 17)."""

import io

import cv2
import numpy as np
from PIL import Image

from src.watermark.dct_embed import compute_psnr, compute_ssim
from src.watermark.render import reassemble_images_to_pdf, render_pdf_to_images


def apply_jpeg_recompression(marked_pdf_bytes: bytes, quality: int) -> tuple[bytes, float, float]:
    """Recompress rendered PDF pages as JPEG at given quality and return (pdf_bytes, psnr, ssim)."""
    rendered = render_pdf_to_images(marked_pdf_bytes)
    attacked: list[np.ndarray] = []
    psnrs: list[float] = []
    ssims: list[float] = []
    for img in rendered.images:
        buf = io.BytesIO()
        Image.fromarray(img).save(buf, format="JPEG", quality=quality)
        rec = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
        attacked.append(rec)
        psnrs.append(compute_psnr(img, rec))
        ssims.append(compute_ssim(img, rec))
    out_pdf = reassemble_images_to_pdf(attacked, rendered.page_sizes_pts, jpeg_quality=quality)
    return out_pdf, float(np.mean(psnrs)), float(np.mean(ssims))


def apply_resize_attack(marked_pdf_bytes: bytes, scale: float) -> tuple[bytes, float, float]:
    """Scale page images and PDF dimensions by `scale` and return (pdf_bytes, psnr_up, ssim_up)."""
    rendered = render_pdf_to_images(marked_pdf_bytes)
    attacked: list[np.ndarray] = []
    scaled_pts: list[tuple[float, float]] = []
    psnrs: list[float] = []
    ssims: list[float] = []
    for img, (w_pt, h_pt) in zip(rendered.images, rendered.page_sizes_pts):
        h, w = img.shape[:2]
        nw, nh = max(64, int(round(w * scale))), max(64, int(round(h * scale)))
        resized = cv2.resize(img, (nw, nh), interpolation=cv2.INTER_AREA if scale < 1.0 else cv2.INTER_CUBIC)
        restored = cv2.resize(resized, (w, h), interpolation=cv2.INTER_CUBIC)
        attacked.append(resized)
        scaled_pts.append((w_pt * scale, h_pt * scale))
        psnrs.append(compute_psnr(img, restored))
        ssims.append(compute_ssim(img, restored))
    out_pdf = reassemble_images_to_pdf(attacked, scaled_pts)
    return out_pdf, float(np.mean(psnrs)), float(np.mean(ssims))


def apply_gaussian_noise(
    marked_pdf_bytes: bytes, sigma: float, seed: int = 2026
) -> tuple[bytes, float, float]:
    """Add zero-mean Gaussian noise with std `sigma` to page pixels."""
    rng = np.random.default_rng(seed)
    rendered = render_pdf_to_images(marked_pdf_bytes)
    attacked: list[np.ndarray] = []
    psnrs: list[float] = []
    ssims: list[float] = []
    for img in rendered.images:
        noise = rng.normal(0.0, sigma, size=img.shape)
        noisy = np.clip(img.astype(np.float32) + noise, 0.0, 255.0).astype(np.uint8)
        attacked.append(noisy)
        psnrs.append(compute_psnr(img, noisy))
        ssims.append(compute_ssim(img, noisy))
    out_pdf = reassemble_images_to_pdf(attacked, rendered.page_sizes_pts)
    return out_pdf, float(np.mean(psnrs)), float(np.mean(ssims))


def apply_gaussian_blur(
    marked_pdf_bytes: bytes, kernel_size: int = 3, sigma: float = 0.6
) -> tuple[bytes, float, float]:
    """Apply Gaussian smoothing filter to page pixels and return (pdf_bytes, psnr, ssim)."""
    rendered = render_pdf_to_images(marked_pdf_bytes)
    attacked: list[np.ndarray] = []
    psnrs: list[float] = []
    ssims: list[float] = []
    for img in rendered.images:
        blurred = cv2.GaussianBlur(img, (kernel_size, kernel_size), sigma)
        attacked.append(blurred)
        psnrs.append(compute_psnr(img, blurred))
        ssims.append(compute_ssim(img, blurred))
    out_pdf = reassemble_images_to_pdf(attacked, rendered.page_sizes_pts)
    return out_pdf, float(np.mean(psnrs)), float(np.mean(ssims))


def apply_print_scan_simulation(
    marked_pdf_bytes: bytes, seed: int = 2026
) -> tuple[bytes, float, float]:
    """Simulate mild print-scan channel: slight blur + gamma shift + JPEG-75 + noise."""
    rng = np.random.default_rng(seed)
    rendered = render_pdf_to_images(marked_pdf_bytes)
    attacked: list[np.ndarray] = []
    psnrs: list[float] = []
    ssims: list[float] = []
    for img in rendered.images:
        blurred = cv2.GaussianBlur(img, (3, 3), 0.6)
        gamma_adj = np.clip(255.0 * ((blurred.astype(np.float32) / 255.0) ** 1.03), 0, 255)
        noisy = np.clip(gamma_adj + rng.normal(0.0, 2.5, size=img.shape), 0, 255).astype(np.uint8)
        buf = io.BytesIO()
        Image.fromarray(noisy).save(buf, format="JPEG", quality=75)
        rec = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
        attacked.append(rec)
        psnrs.append(compute_psnr(img, rec))
        ssims.append(compute_ssim(img, rec))
    out_pdf = reassemble_images_to_pdf(attacked, rendered.page_sizes_pts, jpeg_quality=75)
    return out_pdf, float(np.mean(psnrs)), float(np.mean(ssims))
