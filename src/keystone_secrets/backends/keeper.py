"""Pluggable backends for sealed secret values (local AES-GCM or Vault KV v2)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from keystone_secrets.crypto import open_, seal
from keystone_secrets.protocol import SecretRef


@runtime_checkable
class ValueKeeper(Protocol):
    name: str
    reseals: bool

    def row_key_id(self) -> str: ...

    def readable(self, row_key_id: str) -> bool: ...

    async def seal(
        self, ref: SecretRef, version: int, fields: dict[str, str]
    ) -> tuple[bytes, bytes]: ...

    async def open(
        self,
        ref: SecretRef,
        version: int,
        nonce: bytes,
        ciphertext: bytes,
        *,
        values_key: bytes | None = None,
    ) -> dict[str, str]: ...

    async def forget(self, ref: SecretRef) -> None: ...

    async def health(self) -> str: ...


class LocalKeeper:
    """AES-256-GCM sealing with the store master key (default value keeper)."""

    name = "local"
    reseals = True

    def __init__(self, *, secrets_key: bytes, key_id: str) -> None:
        self._secrets_key = secrets_key
        self._key_id = key_id

    def row_key_id(self) -> str:
        return self._key_id

    def readable(self, row_key_id: str) -> bool:
        return row_key_id == self._key_id

    async def seal(
        self, ref: SecretRef, version: int, fields: dict[str, str]
    ) -> tuple[bytes, bytes]:
        return seal(self._secrets_key, ref.key(), version, fields)

    async def open(
        self,
        ref: SecretRef,
        version: int,
        nonce: bytes,
        ciphertext: bytes,
        *,
        values_key: bytes | None = None,
    ) -> dict[str, str]:
        material = self._secrets_key if values_key is None else values_key
        loaded = open_(material, ref.key(), version, nonce, ciphertext)
        return {k: str(v) for k, v in loaded.items()}

    async def forget(self, ref: SecretRef) -> None:
        return None

    async def health(self) -> str:
        return "ok"

    async def close(self) -> None:
        return None
