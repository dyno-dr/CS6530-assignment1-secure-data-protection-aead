import os

from .aead_providers import get_provider
from .nonce_manager import NonceManager
from .record import ProtectedRecord


class RecordSender:
    def __init__(self, key: bytes, algo: str, nonce_prefix: bytes = None):
        self._provider = get_provider(algo, key)

        if nonce_prefix is not None:
            prefix = nonce_prefix
        else:
            prefix = os.urandom(4)

        self._nonce_manager = NonceManager(prefix=prefix)

    @property
    def algo(self) -> str:
        return self._provider.algo_id

    def protect(self, plaintext: bytes, aad: bytes) -> ProtectedRecord:
        nonce, _counter = self._nonce_manager.get_next_nonce()
        ciphertext_tag  = self._provider.encrypt(plaintext, nonce, aad)
        return ProtectedRecord(
            algo=self._provider.algo_id,
            nonce=nonce,
            ciphertext_tag=ciphertext_tag,
        )
