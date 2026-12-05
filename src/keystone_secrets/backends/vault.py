"""HashiCorp Vault KV v2 value keeper (AppRole authentication)."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import quote

import httpx

from keystone_secrets.protocol import (
    PermissionDenied,
    Scope,
    SecretRef,
    SecretUnreadable,
    StoreUnavailable,
)

logger = logging.getLogger("keystone_secrets.vault")

_VAULT_ROW_KEY_ID = "vault"
_HEALTH_SUBPATH = "_keystone-secrets/health"
_VERSION_FIELD = "keystone_secrets_version"
_FIELDS_FIELD = "fields"


@dataclass(frozen=True)
class VaultConfig:
    addr: str
    role_id: str
    secret_id_file: str
    mount: str = "secret"
    timeout: float = 5.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> VaultConfig:
        missing = [
            name
            for name, var in (
                ("VAULT_ADDR", "addr"),
                ("VAULT_ROLE_ID", "role_id"),
                ("VAULT_SECRET_ID_FILE", "secret_id_file"),
            )
            if not (env.get(name) or "").strip()
        ]
        if missing:
            raise ValueError(missing[0])
        mount = (env.get("VAULT_MOUNT") or "secret").strip() or "secret"
        secret_id_file = env["VAULT_SECRET_ID_FILE"].strip()
        _check_secret_id_file(secret_id_file)
        return cls(
            addr=env["VAULT_ADDR"].strip().rstrip("/"),
            role_id=env["VAULT_ROLE_ID"].strip(),
            secret_id_file=secret_id_file,
            mount=mount,
        )


def vault_path(ref: SecretRef) -> str:
    """Build a unique KV path for `ref` (two namespace segments, quoted segments)."""
    parts = ref.namespace.split("/")
    if len(parts) == 1:
        parts = [parts[0], "_"]
    if not ref.scope_id:
        scope_id_parts = ["-"]
    elif ref.scope == Scope.PROJECT:
        scope_id_parts = ref.scope_id.split("/")
    else:
        scope_id_parts = [ref.scope_id]
    segments = [*parts, ref.scope.value, *scope_id_parts, ref.name]
    return "/".join(quote(segment, safe="") for segment in segments)


def _check_secret_id_file(path: str) -> None:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError("secret id file not found")
    mode = file_path.stat().st_mode & 0o777
    if mode & 0o177:
        raise ValueError("secret id file must be mode 600")
    if file_path.stat().st_uid != os.getuid():
        raise ValueError("secret id file must be owned by the current user")


def _read_secret_id_file(path: str) -> str:
    _check_secret_id_file(path)
    return Path(path).read_text(encoding="utf-8").strip("\n")


class VaultKeeper:
    """Stores secret values in Vault KV v2; metadata stays in the local database."""

    name = "vault"
    reseals = False

    def __init__(
        self,
        config: VaultConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._client = httpx.AsyncClient(
            base_url=config.addr,
            timeout=config.timeout,
            transport=transport,
        )
        self._token: str | None = None
        self._lease_until: float = 0.0
        self._login_lock = asyncio.Lock()

    async def close(self) -> None:
        await self._client.aclose()

    def row_key_id(self) -> str:
        return _VAULT_ROW_KEY_ID

    def readable(self, row_key_id: str) -> bool:
        return row_key_id == _VAULT_ROW_KEY_ID

    async def seal(
        self, ref: SecretRef, version: int, fields: dict[str, str]
    ) -> tuple[bytes, bytes]:
        payload = {_VERSION_FIELD: version, _FIELDS_FIELD: fields}
        path = vault_path(ref)
        await self._write_data(path, payload)
        return b"", b""

    async def open(
        self,
        ref: SecretRef,
        version: int,
        nonce: bytes,
        ciphertext: bytes,
        *,
        values_key: bytes | None = None,
    ) -> dict[str, str]:
        path = vault_path(ref)
        data = await self._read_data(path, version)
        fields = data.get(_FIELDS_FIELD)
        if not isinstance(fields, dict):
            raise SecretUnreadable()
        return {k: str(v) for k, v in fields.items()}

    async def forget(self, ref: SecretRef) -> None:
        path = vault_path(ref)
        url = f"/v1/{self._config.mount}/metadata/{path}"
        try:
            response = await self._request_once(
                "DELETE",
                url,
                retry_transport=False,
                relogin_on_403=False,
            )
        except (StoreUnavailable, PermissionDenied):
            logger.warning("vault forget failed for path %s", path)
            return
        if response.status_code in (200, 204, 404):
            return
        logger.warning("vault forget failed for path %s", path)

    async def health(self) -> str:
        try:
            await self._ensure_token()
            url = f"/v1/{self._config.mount}/data/{_HEALTH_SUBPATH}"
            response = await self._request(
                "GET",
                url,
                retry_transport=True,
                relogin_on_403=True,
            )
            if response.status_code in (200, 404):
                return "ok"
        except (StoreUnavailable, PermissionDenied):
            pass
        return "unavailable"

    async def _ensure_token(self, *, force: bool = False) -> str:
        async with self._login_lock:
            now = time.monotonic()
            if not force and self._token is not None and now < self._lease_until:
                return self._token
            secret_id = _read_secret_id_file(self._config.secret_id_file)
            try:
                response = await self._client.post(
                    "/v1/auth/approle/login",
                    json={"role_id": self._config.role_id, "secret_id": secret_id},
                    timeout=self._config.timeout,
                )
            except httpx.TransportError as exc:
                raise StoreUnavailable("vault login failed") from exc
            if response.status_code == 403:
                raise PermissionDenied()
            if response.status_code >= 400:
                raise StoreUnavailable("vault login failed")
            body = response.json()
            auth = body.get("auth") or {}
            token = auth.get("client_token")
            if not isinstance(token, str) or not token:
                raise StoreUnavailable("vault login failed")
            lease = auth.get("lease_duration")
            duration = float(lease) if isinstance(lease, (int, float)) else 0.0
            self._token = token
            self._lease_until = now + duration * 0.8
            return token

    async def _request_once(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        retry_transport: bool,
        relogin_on_403: bool,
        params: dict | None = None,
    ) -> httpx.Response:
        await self._ensure_token()
        assert self._token is not None
        headers = {"X-Vault-Token": self._token}
        transport_left = 2 if retry_transport else 1
        last_exc: Exception | None = None
        for attempt in range(transport_left):
            try:
                response = await self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    params=params,
                    timeout=self._config.timeout,
                )
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 < transport_left:
                    continue
                raise StoreUnavailable("vault transport error") from exc
            if response.status_code == 403 and relogin_on_403:
                await self._ensure_token(force=True)
                headers = {"X-Vault-Token": self._token}
                response = await self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    params=params,
                    timeout=self._config.timeout,
                )
                if response.status_code == 403:
                    raise PermissionDenied()
            elif response.status_code == 403:
                await self._ensure_token(force=True)
                raise StoreUnavailable("vault request failed")
            return response
        raise StoreUnavailable("vault transport error") from last_exc

    async def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        retry_transport: bool,
        relogin_on_403: bool,
        params: dict | None = None,
    ) -> httpx.Response:
        return await self._request_once(
            method,
            url,
            json_body=json_body,
            retry_transport=retry_transport,
            relogin_on_403=relogin_on_403,
            params=params,
        )

    async def _write_data(self, path: str, payload: dict) -> None:
        url = f"/v1/{self._config.mount}/data/{path}"
        try:
            response = await self._request_once(
                "POST",
                url,
                json_body={"data": payload},
                retry_transport=False,
                relogin_on_403=False,
            )
        except PermissionDenied:
            raise StoreUnavailable("vault write failed") from None
        if response.status_code >= 400:
            raise StoreUnavailable("vault write failed")

    async def _read_data(self, path: str, version: int) -> dict:
        url = f"/v1/{self._config.mount}/data/{path}"
        response = await self._request(
            "GET",
            url,
            retry_transport=True,
            relogin_on_403=True,
        )
        if response.status_code == 404:
            raise SecretUnreadable()
        if response.status_code >= 400:
            raise StoreUnavailable("vault read failed")
        body = response.json()
        data = (body.get("data") or {}).get("data") or {}
        stored_version = data.get(_VERSION_FIELD)
        if stored_version == version:
            return data
        return await self._read_version_from_history(path, version)

    async def _read_version_from_history(self, path: str, version: int) -> dict:
        meta_url = f"/v1/{self._config.mount}/metadata/{path}"
        meta_resp = await self._request(
            "GET",
            meta_url,
            retry_transport=True,
            relogin_on_403=True,
        )
        if meta_resp.status_code == 404:
            raise SecretUnreadable()
        if meta_resp.status_code >= 400:
            raise StoreUnavailable("vault metadata read failed")
        meta_body = meta_resp.json()
        versions = (meta_body.get("data") or {}).get("versions") or {}
        numbers = sorted((int(k) for k in versions), reverse=True)
        data_url = f"/v1/{self._config.mount}/data/{path}"
        for number in numbers:
            entry = versions.get(str(number)) or {}
            if entry.get("destroyed") or entry.get("deletion_time"):
                continue
            response = await self._request(
                "GET",
                data_url,
                retry_transport=True,
                relogin_on_403=True,
                params={"version": str(number)},
            )
            if response.status_code == 404:
                continue
            if response.status_code >= 400:
                raise StoreUnavailable("vault read failed")
            body = response.json()
            data = (body.get("data") or {}).get("data") or {}
            if data.get(_VERSION_FIELD) == version:
                return data
        raise SecretUnreadable()
