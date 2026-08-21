import struct
import threading

from .errors import NonceExhaustedError

PREFIX_SIZE  = 4
COUNTER_SIZE = 8
MAX_COUNTER  = (1 << (COUNTER_SIZE * 8)) - 1


class NonceManager:
    def __init__(self, prefix: bytes, initial_counter: int = 0):
        if len(prefix) != PREFIX_SIZE:
            raise ValueError(f"Nonce prefix must be exactly {PREFIX_SIZE} bytes")
        self._prefix  = prefix
        self._counter = initial_counter
        self._lock    = threading.Lock()

    def get_next_nonce(self) -> tuple:
        with self._lock:
            if self._counter > MAX_COUNTER:
                raise NonceExhaustedError(
                    "Nonce counter exhausted (2^64 values used). "
                    "Rotate the key before sending further records."
                )
            counter = self._counter
            nonce   = self._prefix + struct.pack(">Q", counter)
            self._counter += 1
            return nonce, counter

    def current_counter(self) -> int:
        with self._lock:
            return self._counter
