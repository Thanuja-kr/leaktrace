"""PDF validation, page rendering, and marked-PDF reassembly via PyMuPDF (Phase 8).

Rasterization trade-off note:
Rendering pages to raster images and reassembling a marked PDF ensures reliable
DCT-domain watermark embedding across pages without depending on fragile PDF
metadata, but removes vector selectable text and screen-reader accessibility
structure from the resulting marked copy.
"""

from dataclasses import dataclass
import io

import numpy as np
from PIL import Image
import pymupdf

from src.services.errors import ValidationError, WatermarkError

DEFAULT_RENDER_DPI = 150
MAX_PAGE_COUNT = 50


@dataclass(frozen=True)
class RenderedPDF:
    """Rendered RGB page images and original page point dimensions."""

    images: list[np.ndarray]
    page_sizes_pts: list[tuple[float, float]]
    dpi: int


def validate_pdf_bytes(pdf_bytes: bytes, max_bytes: int = 25 * 1024 * 1024) -> int:
    """Validate PDF signature, size bounds, non-encrypted status, and return page count."""
    if not isinstance(pdf_bytes, (bytes, bytearray)) or len(pdf_bytes) < 16:
        raise ValidationError("Uploaded file is empty or too small to be a valid PDF.")
    if len(pdf_bytes) > max_bytes:
        raise ValidationError(f"PDF exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MiB.")
    if not bytes(pdf_bytes[:8]).lstrip().startswith(b"%PDF-"):
        raise ValidationError("Uploaded file does not have a valid %PDF- header.")

    try:
        with pymupdf.open(stream=bytes(pdf_bytes), filetype="pdf") as doc:
            if doc.is_encrypted:
                raise ValidationError("Password-protected or encrypted input PDFs are not supported.")
            page_count = doc.page_count
            if page_count < 1:
                raise ValidationError("PDF must contain at least one page.")
            if page_count > MAX_PAGE_COUNT:
                raise ValidationError(f"PDF exceeds MVP page limit of {MAX_PAGE_COUNT} pages.")
            return page_count
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("Invalid or corrupted PDF structure.") from exc


def render_pdf_to_images(pdf_bytes: bytes, dpi: int = DEFAULT_RENDER_DPI) -> RenderedPDF:
    """Render each PDF page into an RGB uint8 numpy array."""
    validate_pdf_bytes(pdf_bytes)
    zoom = dpi / 72.0
    matrix = pymupdf.Matrix(zoom, zoom)
    images: list[np.ndarray] = []
    page_sizes_pts: list[tuple[float, float]] = []

    try:
        with pymupdf.open(stream=bytes(pdf_bytes), filetype="pdf") as doc:
            for page in doc:
                rect = page.rect
                page_sizes_pts.append((float(rect.width), float(rect.height)))
                pix = page.get_pixmap(matrix=matrix, colorspace=pymupdf.csRGB, alpha=False)
                arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3).copy()
                images.append(arr)
    except Exception as exc:
        raise WatermarkError("Failed to render PDF pages for watermarking.") from exc

    return RenderedPDF(images=images, page_sizes_pts=page_sizes_pts, dpi=dpi)


def reassemble_images_to_pdf(
    images: list[np.ndarray],
    page_sizes_pts: list[tuple[float, float]],
    jpeg_quality: int | None = None,
) -> bytes:
    """Reassemble watermarked RGB page arrays into a valid PDF document.

    Uses lossless PNG compression by default to preserve DCT watermark fidelity.
    """
    if not images or len(images) != len(page_sizes_pts):
        raise WatermarkError("Mismatched page images and page dimensions for PDF reassembly.")

    out_doc = pymupdf.open()
    try:
        for img_arr, (width_pt, height_pt) in zip(images, page_sizes_pts):
            page = out_doc.new_page(width=width_pt, height=height_pt)
            pil_img = Image.fromarray(img_arr.astype(np.uint8), mode="RGB")
            buf = io.BytesIO()
            if jpeg_quality is not None:
                pil_img.save(buf, format="JPEG", quality=jpeg_quality)
            else:
                pil_img.save(buf, format="PNG")
            page.insert_image(pymupdf.Rect(0, 0, width_pt, height_pt), stream=buf.getvalue())
        return out_doc.tobytes(deflate=True)
    except Exception as exc:
        raise WatermarkError("Failed to reassemble marked PDF pages.") from exc
    finally:
        out_doc.close()
