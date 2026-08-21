from .aead_providers import TAG_SIZE
from .record import ProtectedRecord


def flip_ciphertext_byte(record: ProtectedRecord) -> ProtectedRecord:
    data = bytearray(record.ciphertext_tag)
    ciphertext_len = len(data) - TAG_SIZE
    if ciphertext_len <= 0:
        raise ValueError(
            "Record's plaintext was too short to contain a tamperable "
            "ciphertext byte separate from the tag."
        )
    data[0] ^= 0xFF
    return ProtectedRecord(
        algo=record.algo,
        nonce=record.nonce,
        ciphertext_tag=bytes(data)
    )


def flip_tag_byte(record: ProtectedRecord) -> ProtectedRecord:
    data = bytearray(record.ciphertext_tag)
    if len(data) < TAG_SIZE:
        raise ValueError("Record's ciphertext_tag is shorter than one tag")
    data[-1] ^= 0xFF
    return ProtectedRecord(
        algo=record.algo,
        nonce=record.nonce,
        ciphertext_tag=bytes(data)
    )


def tamper_aad(aad: bytes) -> bytes:
    if len(aad) == 0:
        raise ValueError("Cannot tamper empty AAD")
    data = bytearray(aad)
    data[-1] ^= 0xFF
    return bytes(data)


def replay(record: ProtectedRecord) -> ProtectedRecord:
    return record
