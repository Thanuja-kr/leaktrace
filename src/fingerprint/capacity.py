"""Additional DCT channel on blocks outside V1 schedule."""

import cv2
import numpy as np
import pymupdf

from src.watermark.dct_embed import DCT8_MATRIX as D
from src.watermark.dct_embed import (
    deterministic_block_permutation,
    select_active_blocks,
)
from src.watermark.render import reassemble_images_to_pdf, render_pdf_to_images

from .tardos import digest


def render(raw):
    with pymupdf.open(stream=raw, filetype="pdf") as pdf:
        if sum(p.rect.width * p.rect.height for p in pdf) * 5 > 12000000:
            raise ValueError("Document raster budget exceeded (12 megapixels)")
    return render_pdf_to_images(raw)


def layout(images, length):
    counts = [(im.shape[0] // 8) * (im.shape[1] // 8) for im in images]
    spare = [n - len(select_active_blocks(n)) for n in counts]
    required = (length + 224) * 8
    pages = next((i + 1 for i, x in enumerate(np.cumsum(spare)) if x >= required), None)
    return dict(
        blocks=sum(counts),
        usable_blocks=sum(spare),
        payload_bits=sum(spare) // 8,
        fingerprint_bits=length,
        header_bits=224,
        v2_ecc_bits=0,
        minimum_repetition=8,
        required_pages=pages,
        available_pages=len(images),
        required_blocks=required,
    )


def bits(h):
    return np.unpackbits(np.frombuffer(bytes.fromhex(h), dtype="u1"))


def channel(raw, book, binding=None, rid=None):
    r = render(raw)
    size = len(book["p"]) + 224
    info = layout(r.images, size - 224)
    if not info["required_pages"]:
        raise ValueError(f"Insufficient capacity: {info}")
    marker = bits(digest(["LT2", digest(book)])[:24])
    if binding:
        payload = np.r_[marker, bits(binding[:32]), list(map(int, book["words"][rid]))]
    sums = np.zeros(size)
    hits = np.zeros(size)
    offset = 0
    for im in r.images:
        h, w = im.shape[0] // 8, im.shape[1] // 8
        pos = deterministic_block_permutation(h * w)[len(select_active_blocks(h * w)) :]
        idx = (np.arange(len(pos)) + offset) % size
        offset += len(pos)
        y = cv2.cvtColor(im, cv2.COLOR_RGB2GRAY)[: h * 8, : w * 8].astype("f")
        blocks = y.reshape(h, 8, w, 8).transpose(0, 2, 1, 3).reshape(-1, 8, 8)
        z = D @ blocks[pos] @ D.T
        diff = z[:, 2, 1] - z[:, 1, 2]
        if binding:
            change = ((2.0 * payload[idx] - 1) * 20 - diff) / 2
            z[:, 2, 1] += change
            z[:, 1, 2] -= change
            delta = np.zeros_like(blocks)
            delta[pos] = D.T @ z @ D - blocks[pos]
            shift = (
                delta.reshape(h, w, 8, 8).transpose(0, 2, 1, 3).reshape(h * 8, w * 8)
            )
            region = im[: h * 8, : w * 8]
            region[:] = np.clip(np.rint(region.astype("f") + shift[:, :, None]), 0, 255)
        else:
            sums += np.bincount(idx, weights=np.clip(diff, -20, 20), minlength=size)
            hits += np.bincount(idx, minlength=size)
    if binding:
        return reassemble_images_to_pdf(r.images, r.page_sizes_pts)
    soft = sums / hits
    decoded = np.where(abs(soft) < 1.6, -1, (soft > 0).astype(int))
    return (
        bool(np.array_equal(decoded[:96], marker)),
        decoded[224:],
        decoded[96:224],
        info,
    )
