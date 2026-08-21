import struct

from .aead_providers import get_provider
from .errors import ReplayError
from .nonce_manager import COUNTER_SIZE
from .record import ProtectedRecord
from .replay_detector import DEFAULT_WINDOW_SIZE, ReplayDetector


class RecordReceiver:
    def __init__(self, key: bytes, algo: str, replay_window: int = DEFAULT_WINDOW_SIZE):
        self._provider        = get_provider(algo, key)
        self._replay_detector = ReplayDetector(window_size=replay_window)

    @property
    def algo(self) -> str:
        return self._provider.algo_id

    def recover(self, record: ProtectedRecord, aad: bytes) -> bytes:
        if record.algo != self._provider.algo_id:
            raise ValueError(
                f"Record algo '{record.algo}' does not match this "
                f"receiver's configured algo '{self._provider.algo_id}'"
            )

        counter = struct.unpack(">Q", record.nonce[-COUNTER_SIZE:])[0]

        if self._replay_detector.is_replay(record.algo, counter):
            raise ReplayError(
                f"Replay detected: record with counter {counter} for "
                f"algo '{record.algo}' has already been processed."
            )

        plaintext = self._provider.decrypt(record.ciphertext_tag, record.nonce, aad)

        self._replay_detector.mark_seen(record.algo, counter)
        return plaintext
