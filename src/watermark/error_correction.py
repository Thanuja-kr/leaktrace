"""Reed-Solomon error correction encoding and bit conversion for fingerprint payloads."""

import numpy as np
from reedsolo import RSCodec, ReedSolomonError

from src.fingerprint.generator import PAYLOAD_SIZE_BYTES
from src.services.errors import WatermarkError

RS_PARITY_BYTES = 16  # Corrects up to 8 corrupted bytes across 32 encoded bytes
ENCODED_BYTES = PAYLOAD_SIZE_BYTES + RS_PARITY_BYTES  # 32 bytes = 256 bits
ENCODED_BITS = ENCODED_BYTES * 8


def encode_payload_with_ecc(payload: bytes, nsym: int = RS_PARITY_BYTES) -> np.ndarray:
    """Encode 16-byte fingerprint payload with Reed-Solomon ECC and return 1D bit array (uint8)."""
    if len(payload) != PAYLOAD_SIZE_BYTES:
        raise WatermarkError(f"Expected {PAYLOAD_SIZE_BYTES}-byte payload for ECC encoding.")
    codec = RSCodec(nsym)
    encoded_bytes = bytes(codec.encode(payload))
    byte_arr = np.frombuffer(encoded_bytes, dtype=np.uint8)
    bits = np.unpackbits(byte_arr)
    return bits.astype(np.uint8)


def decode_payload_with_ecc(bits: np.ndarray, nsym: int = RS_PARITY_BYTES) -> tuple[bytes, int]:
    """Decode bit array using Reed-Solomon ECC and return (payload_bytes, corrected_errors)."""
    expected_bits = (PAYLOAD_SIZE_BYTES + nsym) * 8
    if len(bits) != expected_bits:
        raise WatermarkError(f"Expected {expected_bits} extracted bits, got {len(bits)}.")
    packed = np.packbits(bits.astype(np.uint8)).tobytes()
    codec = RSCodec(nsym)
    try:
        decoded_msg, _decoded_full, errata_pos = codec.decode(packed)
        return bytes(decoded_msg), len(errata_pos)
    except ReedSolomonError as exc:
        raise WatermarkError("Reed-Solomon error correction failed to recover payload.") from exc
