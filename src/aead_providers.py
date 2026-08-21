from abc import ABC, abstractmethod

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .errors import AuthenticationError

NONCE_SIZE = 12
TAG_SIZE = 16


class AEADProvider(ABC):

    @property
    @abstractmethod
    def algo_id(self) -> str:
        raise NotImplementedError

    @property
    @abstractmethod
    def nonce_size(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def encrypt(self, plaintext: bytes, nonce: bytes, aad: bytes) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def decrypt(self, ciphertext_tag: bytes, nonce: bytes, aad: bytes) -> bytes:
        raise NotImplementedError


class AESGCMProvider(AEADProvider):

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-GCM key must be 16, 24, or 32 bytes long")
        self._aead = AESGCM(key)

    @property
    def algo_id(self) -> str:
        return "AES-GCM"

    @property
    def nonce_size(self) -> int:
        return NONCE_SIZE

    def encrypt(self, plaintext: bytes, nonce: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes for AES-GCM")
        return self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, ciphertext_tag: bytes, nonce: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes for AES-GCM")
        try:
            return self._aead.decrypt(nonce, ciphertext_tag, aad)
        except InvalidTag as exc:
            raise AuthenticationError(
                "AES-GCM authentication failed: ciphertext, tag, or AAD "
                "does not match, or the wrong key was used."
            ) from exc


class ChaCha20Poly1305Provider(AEADProvider):

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 key must be exactly 32 bytes long")
        self._aead = ChaCha20Poly1305(key)

    @property
    def algo_id(self) -> str:
        return "CHACHA20-POLY1305"

    @property
    def nonce_size(self) -> int:
        return NONCE_SIZE

    def encrypt(self, plaintext: bytes, nonce: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes for ChaCha20-Poly1305")
        return self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, ciphertext_tag: bytes, nonce: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes for ChaCha20-Poly1305")
        try:
            return self._aead.decrypt(nonce, ciphertext_tag, aad)
        except InvalidTag as exc:
            raise AuthenticationError(
                "ChaCha20-Poly1305 authentication failed: ciphertext, tag, "
                "or AAD does not match, or the wrong key was used."
            ) from exc


_ALGO_REGISTRY = {
    "AES-GCM": AESGCMProvider,
    "CHACHA20-POLY1305": ChaCha20Poly1305Provider,
}


def get_provider(algo_id: str, key: bytes) -> AEADProvider:
    try:
        provider_cls = _ALGO_REGISTRY[algo_id]
    except KeyError:
        raise ValueError(
            f"Unsupported AEAD algorithm '{algo_id}'. "
            f"Supported: {list(_ALGO_REGISTRY)}"
        ) from None
    return provider_cls(key)
