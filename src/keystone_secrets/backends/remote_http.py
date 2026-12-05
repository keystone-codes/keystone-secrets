"""HTTP client for protocol v1 (`remote-http` backend)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Sequence
from urllib.parse import quote, urlencode

import httpx

from keystone_secrets._version import __version__
from keystone_secrets.protocol import (
    Actor,
    AuditEvent,
    AuditFilter,
    Binding,
    Caller,
    Health,
    InvalidFields,
    PermissionDenied,
    Scope,
    SecretInUse,
    SecretMeta,
    SecretNotFound,
    SecretRef,
    SecretUnreadable,
    StoreUnavailable,
    Subject,
    normalize_subject,
    validate_fields,
    validate_public,
    validate_purpose,
)
from keystone_secrets.wire import (
    ERROR_STATUS,
    audit_from_json,
    binding_from_json,
    health_from_json,
    meta_from_json,
    ref_from_json,
    ref_to_json,
)

_LOG = logging.getLogger("keystone_secrets.remote")
_TOKEN_RE = re.compile(r"^sst_[0-9a-f]{12}_[-A-Za-z0-9_]+$")


class RemoteHttpStore:
    """SecretStore over protocol v1 with a service token and optional identity header."""

    def __init__(
        self,
        url: str,
        token: str,
        *,
        identity_header: str | None = None,
        timeout: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not token or not _TOKEN_RE.fullmatch(token):
            raise ValueError("invalid service token")
        self._base = url.rstrip("/")
        self._token = token
        self._identity_header = (
            "X-Keystone-Identity" if identity_header is None else identity_header
        )
        self._timeout = timeout
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._version_warned = False

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _client_or_create(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base,
                timeout=self._timeout,
                transport=self._transport,
            )
        return self._client

    def _headers(self, identity: str | None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self._token}"}
        if identity and self._identity_header:
            headers[self._identity_header] = identity
        return headers

    def _secret_path(self, ref: SecretRef) -> str:
        return f"/v1/secrets/{ref.key()}"

    async def put(
        self,
        ref: SecretRef,
        fields: dict[str, str],
        *,
        actor: Actor,
        public: dict | None = None,
        identity: str | None = None,
    ) -> SecretMeta:
        validate_fields(fields, public=public)
        body: dict[str, object] = {"fields": dict(fields)}
        if public is not None:
            body["public"] = dict(public)
        data = await self._json_request(
            "PUT",
            self._secret_path(ref),
            json_body=body,
            identity=identity,
        )
        return meta_from_json(data)

    async def update_public(
        self,
        ref: SecretRef,
        public: dict,
        *,
        actor: Actor,
        identity: str | None = None,
    ) -> SecretMeta:
        validate_public(public)
        data = await self._json_request(
            "PATCH",
            self._secret_path(ref),
            json_body={"public": dict(public)},
            identity=identity,
        )
        return meta_from_json(data)

    async def meta(self, ref: SecretRef, *, identity: str | None = None) -> SecretMeta | None:
        try:
            data = await self._json_request(
                "GET",
                self._secret_path(ref),
                identity=identity,
                retry_read=True,
            )
        except SecretNotFound:
            return None
        return meta_from_json(data)

    async def list(
        self,
        namespace: str,
        scope: Scope | None = None,
        scope_id: str | None = None,
        *,
        identity: str | None = None,
    ) -> list[SecretMeta]:
        query: dict[str, str] = {}
        if scope is not None:
            query["scope"] = scope.value
        if scope_id is not None:
            query["scope_id"] = scope_id
        path = f"/v1/secrets/{quote(namespace, safe='')}"
        if query:
            path = f"{path}?{urlencode(query)}"
        data = await self._json_request("GET", path, identity=identity, retry_read=True)
        if not isinstance(data, list):
            raise StoreUnavailable("unexpected list response")
        return [meta_from_json(item) for item in data]

    async def delete(self, ref: SecretRef, *, actor: Actor, identity: str | None = None) -> None:
        await self._empty_request("DELETE", self._secret_path(ref), identity=identity)

    async def bind(
        self,
        namespace: str,
        subject: Subject,
        ref: SecretRef,
        *,
        actor: Actor,
        position: int | None = None,
        identity: str | None = None,
    ) -> Binding:
        normalized = normalize_subject(subject.value)
        if position is not None and (normalized == "default" or normalized.startswith("user:")):
            raise ValueError("position is only valid for a role binding")
        if position is not None and position < 1:
            raise ValueError("position must be 1 or greater")
        if ref.namespace != namespace:
            raise ValueError("ref belongs to another namespace")
        body: dict[str, object] = {
            "subject": normalized,
            "ref": ref_to_json(ref),
        }
        if position is not None:
            body["position"] = position
        data = await self._json_request(
            "PUT",
            f"/v1/bindings/{quote(namespace, safe='')}",
            json_body=body,
            identity=identity,
        )
        return binding_from_json(data)

    async def bind_roles(
        self,
        namespace: str,
        ordered: Sequence[tuple[str, SecretRef]],
        *,
        actor: Actor,
        identity: str | None = None,
    ) -> list[Binding]:
        rows: list[dict[str, object]] = []
        seen: set[str] = set()
        for subject, ref in ordered:
            name = normalize_subject(subject)
            if not name.startswith("role:"):
                raise ValueError("bind_roles accepts only role subjects")
            if name in seen:
                raise ValueError("duplicate role")
            seen.add(name)
            if ref.namespace != namespace:
                raise ValueError("ref belongs to another namespace")
            rows.append({"role": subject, "ref": ref_to_json(ref)})
        data = await self._json_request(
            "PUT",
            f"/v1/bindings/{quote(namespace, safe='')}/roles",
            json_body={"roles": rows},
            identity=identity,
        )
        if not isinstance(data, list):
            raise StoreUnavailable("unexpected bind_roles response")
        return [binding_from_json(item) for item in data]

    async def unbind(
        self,
        namespace: str,
        subject: Subject,
        *,
        actor: Actor,
        identity: str | None = None,
    ) -> None:
        normalized = normalize_subject(subject.value)
        path = f"/v1/bindings/{quote(namespace, safe='')}?subject={quote(normalized, safe='')}"
        await self._empty_request("DELETE", path, identity=identity)

    async def bindings(self, namespace: str, *, identity: str | None = None) -> list[Binding]:
        data = await self._json_request(
            "GET",
            f"/v1/bindings/{quote(namespace, safe='')}",
            identity=identity,
            retry_read=True,
        )
        if not isinstance(data, list):
            raise StoreUnavailable("unexpected bindings response")
        return [binding_from_json(item) for item in data]

    async def resolve(
        self,
        namespace: str,
        *,
        sub: str,
        roles: Sequence[str],
        identity: str | None = None,
    ) -> SecretRef | None:
        body = {"sub": sub, "roles": list(roles)}
        data = await self._json_request(
            "POST",
            f"/v1/resolve/{quote(namespace, safe='')}",
            json_body=body,
            identity=identity,
            retry_read=True,
        )
        if not isinstance(data, dict):
            raise StoreUnavailable("unexpected resolve response")
        ref_obj = data.get("ref")
        if ref_obj is None:
            return None
        return ref_from_json(ref_obj)

    async def use(
        self,
        ref: SecretRef,
        *,
        purpose: str,
        caller: Caller,
        on_behalf_of: str | None,
        on_behalf_verified: bool = False,
        identity: str | None = None,
    ) -> dict[str, str]:
        validate_purpose(purpose)
        body: dict[str, object] = {
            "ref": ref_to_json(ref),
            "purpose": purpose,
            "on_behalf_of": on_behalf_of,
        }
        data = await self._json_request(
            "POST",
            f"/v1/use/{quote(ref.namespace, safe='')}",
            json_body=body,
            identity=identity,
            retry_use=True,
        )
        if not isinstance(data, dict):
            raise StoreUnavailable("unexpected use response")
        fields = data.get("fields")
        if not isinstance(fields, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in fields.items()
        ):
            raise StoreUnavailable("unexpected use response")
        return dict(fields)

    async def audit(self, filter: AuditFilter, *, identity: str | None = None) -> list[AuditEvent]:
        if filter.namespace is None:
            raise ValueError("namespace is required")
        query: dict[str, str] = {"ns": filter.namespace, "limit": str(filter.limit)}
        if filter.ref is not None:
            query["ref"] = filter.ref
        if filter.event is not None:
            query["event"] = filter.event
        if filter.since is not None:
            query["since"] = filter.since.astimezone().isoformat()
        path = f"/v1/audit?{urlencode(query)}"
        data = await self._json_request("GET", path, identity=identity, retry_read=True)
        if not isinstance(data, list):
            raise StoreUnavailable("unexpected audit response")
        return [audit_from_json(item) for item in data]

    async def health(self, *, identity: str | None = None) -> Health:
        data = await self._json_request("GET", "/v1/health", identity=identity, retry_read=True)
        health = health_from_json(data)
        if (
            health.library_version
            and health.library_version != __version__
            and not self._version_warned
        ):
            _LOG.warning(
                "secrets service library_version %s differs from client %s",
                health.library_version,
                __version__,
            )
            self._version_warned = True
        return health

    async def _json_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, object] | None = None,
        identity: str | None = None,
        retry_read: bool = False,
        retry_use: bool = False,
    ) -> object:
        response = await self._send(
            method,
            path,
            json_body=json_body,
            identity=identity,
            retry_read=retry_read,
            retry_use=retry_use,
        )
        if response.status_code == 204:
            return None
        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            raise StoreUnavailable("invalid response body") from exc
        if response.is_success:
            return payload
        self._raise_for_body(response.status_code, payload)
        raise AssertionError("unreachable")

    async def _empty_request(
        self,
        method: str,
        path: str,
        *,
        identity: str | None = None,
    ) -> None:
        response = await self._send(
            method, path, identity=identity, retry_read=False, retry_use=False
        )
        if response.status_code == 204:
            return
        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            raise StoreUnavailable("invalid response body") from exc
        self._raise_for_body(response.status_code, payload)

    async def _send(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, object] | None = None,
        identity: str | None = None,
        retry_read: bool,
        retry_use: bool,
    ) -> httpx.Response:
        client = self._client_or_create()
        headers = self._headers(identity)
        content = None if json_body is None else json.dumps(json_body).encode("utf-8")
        if content is not None:
            headers = {**headers, "Content-Type": "application/json"}
        attempts = 1
        if retry_read or retry_use:
            attempts = 2
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                response = await client.request(method, path, headers=headers, content=content)
                return response
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise StoreUnavailable("transport error") from exc
                if not retry_read and not retry_use:
                    raise StoreUnavailable("transport error") from exc
                if retry_use and not isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
                    raise StoreUnavailable("transport error") from exc
        raise StoreUnavailable("transport error") from last_exc

    def _raise_for_body(self, status: int, payload: object) -> None:
        if not isinstance(payload, dict):
            raise StoreUnavailable("unexpected error response")
        code = payload.get("code")
        detail = payload.get("detail", "")
        if not isinstance(code, str):
            if status >= 500 or status not in set(ERROR_STATUS.values()):
                raise StoreUnavailable("service unavailable")
            raise StoreUnavailable("unexpected error response")
        if not isinstance(detail, str):
            detail = ""
        if code == "invalid":
            raise InvalidFields(detail or "invalid request")
        if code in ("no_token", "permission", "identity_unverified", "identity_mismatch"):
            raise PermissionDenied(detail or code, code=code)
        if code == "not_found":
            raise SecretNotFound(detail or "not found")
        if code == "in_use":
            raise SecretInUse([])
        if code == "unreadable":
            raise SecretUnreadable(detail or "unreadable")
        raise StoreUnavailable(detail or "service unavailable")
