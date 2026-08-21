import struct
from dataclasses import dataclass

from .aead_providers import NONCE_SIZE

_ALGO_TO_BYTE = {
    "AES-GCM": 0x01,
    "CHACHA20-POLY1305": 0x02,
}
_BYTE_TO_ALGO = {v: k for k, v in _ALGO_TO_BYTE.items()}

_HEADER_FORMAT = f">B{NONCE_SIZE}sI"
_HEADER_SIZE   = struct.calcsize(_HEADER_FORMAT)


@dataclass(frozen=True)
class ProtectedRecord:
    algo: str
    nonce: bytes
    ciphertext_tag: bytes

    def serialize(self) -> bytes:
        if self.algo not in _ALGO_TO_BYTE:
            raise ValueError(f"Unknown algo '{self.algo}', cannot serialize")
        if len(self.nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes, got {len(self.nonce)}")

        header = struct.pack(
            _HEADER_FORMAT,
            _ALGO_TO_BYTE[self.algo],
            self.nonce,
            len(self.ciphertext_tag),
        )
        return header + self.ciphertext_tag

    @staticmethod
    def deserialize(data: bytes) -> "ProtectedRecord":
        if len(data) < _HEADER_SIZE:
            raise ValueError(
                f"Data too short to contain a valid header "
                f"(need {_HEADER_SIZE} bytes, got {len(data)})"
            )

        algo_byte, nonce, ct_len = struct.unpack(_HEADER_FORMAT, data[:_HEADER_SIZE])

        algo = _BYTE_TO_ALGO.get(algo_byte)
        if algo is None:
            raise ValueError(f"Unknown algo id byte 0x{algo_byte:02x}")

        ciphertext_tag = data[_HEADER_SIZE:_HEADER_SIZE + ct_len]
        if len(ciphertext_tag) != ct_len:
            raise ValueError(
                f"Truncated record: expected {ct_len} ciphertext_tag bytes, "
                f"got {len(ciphertext_tag)}"
            )

        return ProtectedRecord(algo=algo, nonce=nonce, ciphertext_tag=ciphertext_tag)
