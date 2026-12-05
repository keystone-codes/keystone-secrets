"""Protocol v1 request handler with no web framework.

Paths are matched on the raw ASGI path. Percent-encoded slashes stay inside one
segment until this module unquotes them, the same way `SecretRef.parse` does.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import parse_qs, unquote

from keystone_secrets.protocol import (
    PROTOCOL_V1_ROUTES,
    TOKEN_ONLY,
    Actor,
    AuditFilter,
    InvalidFields,
    InvalidRef,
    Permission,
    PermissionDenied,
    SchemaMissing,
    Scope,
    SecretInUse,
    SecretNotFound,
    SecretRef,
    SecretStore,
    SecretUnreadable,
    Subject,
    validate_purpose,
)
from keystone_secrets.server.identity import IdentityRejected, IdentityVerifier, VerifiedPerson
from keystone_secrets.server.tokens import ServiceToken, TokenRegistry
from keystone_secrets.wire import (
    ERROR_STATUS,
    audit_to_json,
    binding_to_json,
    health_to_json,
    meta_to_json,
    ref_from_json,
    ref_to_json,
    use_response_to_json,
)

_LOG = logging.getLogger("keystone_secrets.server")
_MAX_AUDIT_REF = 1024


@dataclass(frozen=True)
class CoreRequest:
    method: str
    raw_path: str
    query: str
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class CoreResponse:
    status: int
    body: dict | list | None


@dataclass(frozen=True)
class _Match:
    method: str
    template: str
    permission: str
    params: dict[str, str]


@dataclass
class _LogCtx:
    method: str
    template: str = "-"
    service: str = "-"


@dataclass(frozen=True)
class _Person:
    person: str | None
    verified: bool


class ProtocolCore:
    def __init__(
        self,
        store: SecretStore,
        tokens: TokenRegistry,
        *,
        identity: IdentityVerifier | None,
        max_body: int = 1024 * 1024,
    ) -> None:
        self._store = store
        self._tokens = tokens
        self._identity = identity
        self.max_body = max_body

    async def handle(self, request: CoreRequest) -> CoreResponse:
        ctx = _LogCtx(method=request.method.upper())
        try:
            response = await self._handle(request, ctx)
        except Exception as exc:
            _LOG.warning("request failed: %s", type(exc).__name__)
            response = _err("unavailable", "unavailable")
        service = ctx.service.replace("\n", "").replace("\r", "")
        _LOG.info("%s %s %s %s", ctx.method, ctx.template, response.status, service)
        return response

    async def health_probe(self) -> CoreResponse:
        try:
            health = await self._store.health()
        except Exception as exc:
            _LOG.warning("health probe failed: %s", type(exc).__name__)
            return CoreResponse(503, {"status": "unavailable"})
        if health.status == "ok":
            return CoreResponse(200, {"status": "ok"})
        return CoreResponse(503, {"status": "unavailable"})

    async def _handle(self, request: CoreRequest, ctx: _LogCtx) -> CoreResponse:
        if len(request.body) > self.max_body:
            return _err("too_large", "body too large")
        matched = _match(ctx.method, request.raw_path)
        if matched is None:
            if _path_known(request.raw_path):
                return CoreResponse(405, {"code": "invalid", "detail": "method not allowed"})
            return _err("not_found", "not found")
        ctx.template = matched.template

        raw_token = _bearer(request.headers)
        if raw_token is None:
            return _err("no_token", "no token")
        try:
            token = await self._tokens.authenticate(raw_token)
        except SchemaMissing:
            raise
        except Exception as exc:
            _LOG.warning("token lookup failed: %s", type(exc).__name__)
            return _err("unavailable", "unavailable")
        if token is None:
            return _err("no_token", "no token")
        ctx.service = token.name

        namespace = _namespace_for(matched, request.query)
        if matched.permission != TOKEN_ONLY:
            if namespace is None:
                return _err("invalid", "invalid request")
            if not _namespace_ok(namespace):
                return _err("invalid", "invalid request")
            try:
                permission = Permission(matched.permission)
            except ValueError:
                return _err("invalid", "invalid request")
            if not token.caller().allows(namespace, permission):
                await self._deny(
                    code="permission",
                    namespace=namespace,
                    ref=_ref_hint(matched, request),
                    service=token.name,
                    purpose=_purpose_hint(request.body),
                )
                return _err("permission", "permission denied")

        person = await self._person(matched, request, token, namespace)
        if isinstance(person, CoreResponse):
            return person

        try:
            return await self._dispatch(matched, request, token, namespace, person)
        except Exception as exc:
            return _store_error(exc)

    async def _person(
        self,
        matched: _Match,
        request: CoreRequest,
        token: ServiceToken,
        namespace: str | None,
    ) -> _Person | CoreResponse:
        obj = _peek_object(request.body)
        if obj is not None and "on_behalf_verified" in obj:
            return _err("invalid", "invalid request")
        header = request.headers.get("x-keystone-identity", "").strip()
        try:
            body_sub, body_roles, body_on_behalf = _named_in_body(matched.template, obj)
        except ValueError:
            return _err("invalid", "invalid request")
        names_person = bool(header) or body_sub is not None or body_on_behalf is not None
        if not names_person:
            return _Person(None, False)

        verified: VerifiedPerson | None = None
        if header:
            if self._identity is None:
                verified = None
            else:
                try:
                    verified = await self._identity.verify(
                        header,
                        audiences=token.identity_audiences,
                    )
                except IdentityRejected:
                    verified = None
        if verified is not None:
            mismatch = _identity_conflict(verified, body_sub, body_roles, body_on_behalf)
            if mismatch == "invalid":
                return _err("invalid", "invalid request")
            if mismatch == "mismatch":
                await self._deny(
                    code="identity_mismatch",
                    namespace=namespace or "",
                    ref=_ref_hint(matched, request),
                    service=token.name,
                    purpose=_purpose_hint(request.body),
                    person=body_on_behalf or body_sub,
                )
                return _err("identity_mismatch", "identity mismatch")
            return _Person(verified.sub, True)

        if token.require_identity:
            await self._deny(
                code="identity_unverified",
                namespace=namespace or "",
                ref=_ref_hint(matched, request),
                service=token.name,
                purpose=_purpose_hint(request.body),
                person=body_on_behalf or body_sub,
            )
            return _err("identity_unverified", "identity unverified")
        if (
            body_on_behalf is not None
            and body_sub is not None
            and body_on_behalf.casefold() != body_sub.casefold()
        ):
            return _err("invalid", "invalid request")
        claimed = body_on_behalf or body_sub
        return _Person(claimed, False)

    async def _deny(
        self,
        *,
        code: str,
        namespace: str,
        ref: str | None,
        service: str,
        purpose: str | None,
        person: str | None = None,
    ) -> None:
        if not namespace:
            return
        await self._store.record_denied(  # type: ignore[attr-defined]
            namespace=namespace,
            ref=ref,
            service=service,
            code=code,
            purpose=purpose,
            person=person,
            person_verified=False,
        )

    async def _dispatch(
        self,
        matched: _Match,
        request: CoreRequest,
        token: ServiceToken,
        namespace: str | None,
        person: _Person,
    ) -> CoreResponse:
        template = matched.template
        actor = Actor(
            service=token.name,
            person=person.person,
            person_verified=bool(person.verified and person.person),
            via="api",
        )
        if template == "/v1/health":
            health = await self._store.health()
            return CoreResponse(200, health_to_json(health))
        if template == "/v1/audit":
            return await self._audit(request.query)
        if namespace is None:
            return _err("invalid", "invalid request")
        if template == "/v1/secrets/{ns}/{scope}/{scope_id}/{name}":
            return await self._secret_item(matched, request, actor)
        if template == "/v1/secrets/{ns}":
            return await self._secret_list(namespace, request.query)
        if template == "/v1/bindings/{ns}/roles":
            return await self._bind_roles(namespace, request.body, actor)
        if template == "/v1/bindings/{ns}":
            return await self._bindings(namespace, matched.method, request, actor)
        if template == "/v1/resolve/{ns}":
            return await self._resolve(namespace, request.body)
        if template == "/v1/use/{ns}":
            return await self._use(namespace, request.body, token, person)
        return _err("not_found", "not found")

    async def _secret_item(
        self,
        matched: _Match,
        request: CoreRequest,
        actor: Actor,
    ) -> CoreResponse:
        ref = _ref_from_path(matched.params)
        if matched.method == "GET":
            meta = await self._store.meta(ref)
            if meta is None:
                return _err("not_found", "not found")
            return CoreResponse(200, meta_to_json(meta))
        if matched.method == "DELETE":
            await self._store.delete(ref, actor=actor)
            return CoreResponse(204, None)
        obj = _object(request.body)
        if matched.method == "PUT":
            fields = obj.get("fields")
            if not isinstance(fields, dict):
                raise InvalidFields("fields must be an object")
            public = obj.get("public") if "public" in obj else None
            meta = await self._store.put(ref, fields, actor=actor, public=public)
            return CoreResponse(200, meta_to_json(meta))
        if "public" not in obj or not isinstance(obj["public"], dict):
            raise InvalidFields("public must be an object")
        meta = await self._store.update_public(ref, obj["public"], actor=actor)
        return CoreResponse(200, meta_to_json(meta))

    async def _secret_list(self, namespace: str, query: str) -> CoreResponse:
        scope_text = _query_first(query, "scope")
        scope_id = _query_first(query, "scope_id")
        scope = None
        if scope_text is not None:
            scope = Scope(scope_text)
        metas = await self._store.list(namespace, scope, scope_id)
        return CoreResponse(200, [meta_to_json(meta) for meta in metas])

    async def _bindings(
        self,
        namespace: str,
        method: str,
        request: CoreRequest,
        actor: Actor,
    ) -> CoreResponse:
        if method == "GET":
            rows = await self._store.bindings(namespace)
            return CoreResponse(200, [binding_to_json(row) for row in rows])
        if method == "DELETE":
            subject_text = _query_first(request.query, "subject")
            if not subject_text:
                raise ValueError("subject is required")
            await self._store.unbind(namespace, Subject.parse(subject_text), actor=actor)
            return CoreResponse(204, None)
        obj = _object(request.body)
        subject_text = obj.get("subject")
        if not isinstance(subject_text, str):
            raise ValueError("subject is required")
        ref = ref_from_json(obj.get("ref"))
        _same_namespace(ref, namespace)
        position = obj.get("position") if "position" in obj else None
        if position is not None and (not isinstance(position, int) or isinstance(position, bool)):
            raise ValueError("position must be an integer")
        binding = await self._store.bind(
            namespace,
            Subject.parse(subject_text),
            ref,
            actor=actor,
            position=position,
        )
        return CoreResponse(200, binding_to_json(binding))

    async def _bind_roles(self, namespace: str, body: bytes, actor: Actor) -> CoreResponse:
        obj = _object(body)
        rows = obj.get("roles")
        if not isinstance(rows, list):
            raise ValueError("roles must be a list")
        ordered: list[tuple[str, SecretRef]] = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("role binding must be an object")
            role = row.get("role")
            if not isinstance(role, str):
                raise ValueError("role must be a string")
            ref = ref_from_json(row.get("ref"))
            _same_namespace(ref, namespace)
            ordered.append((role, ref))
        bindings = await self._store.bind_roles(namespace, ordered, actor=actor)
        return CoreResponse(200, [binding_to_json(item) for item in bindings])

    async def _resolve(self, namespace: str, body: bytes) -> CoreResponse:
        obj = _object(body)
        sub, roles = _subject_fields(obj)
        found = await self._store.resolve(namespace, sub=sub, roles=roles)
        return CoreResponse(200, {"ref": None if found is None else ref_to_json(found)})

    async def _use(
        self,
        namespace: str,
        body: bytes,
        token: ServiceToken,
        person: _Person,
    ) -> CoreResponse:
        obj = _object(body)
        purpose = obj.get("purpose")
        if not isinstance(purpose, str):
            raise ValueError("purpose is required")
        validate_purpose(purpose)
        has_ref = "ref" in obj and obj.get("ref") is not None
        has_sub = "sub" in obj and obj.get("sub") is not None
        if has_ref == has_sub:
            raise ValueError("invalid use request")
        on_behalf = person.person
        verified = bool(person.verified and person.person)
        if has_ref:
            ref = ref_from_json(obj.get("ref"))
            _same_namespace(ref, namespace)
        else:
            sub, roles = _subject_fields(obj)
            found = await self._store.resolve(namespace, sub=sub, roles=roles)
            if found is None:
                return _err("not_found", "not found")
            ref = found
        meta = await self._store.meta(ref)
        version = meta.version if meta is not None else 0
        fields = await self._store.use(
            ref,
            purpose=purpose,
            caller=token.caller(),
            on_behalf_of=on_behalf,
            on_behalf_verified=verified,
        )
        if meta is None:
            version = 0
        return CoreResponse(200, use_response_to_json(ref, version, fields))

    async def _audit(self, query: str) -> CoreResponse:
        namespace = _query_first(query, "ns")
        if not namespace or not _namespace_ok(namespace):
            raise ValueError("namespace is required")
        limit_text = _query_first(query, "limit")
        if limit_text is None:
            limit = 1000
        else:
            try:
                limit = int(limit_text)
            except ValueError as exc:
                raise ValueError("invalid limit") from exc
            if limit < 1 or limit > 1000:
                raise ValueError("invalid limit")
        since_text = _query_first(query, "since")
        since = _parse_since(since_text) if since_text else None
        ref = _query_first(query, "ref")
        event = _query_first(query, "event")
        rows = await self._store.audit(
            AuditFilter(
                namespace=namespace,
                ref=ref,
                event=event,
                since=since,
                limit=limit,
            )
        )
        return CoreResponse(200, [audit_to_json(row) for row in rows])


def _match(method: str, raw_path: str) -> _Match | None:
    segments = _segments(raw_path)
    for route_method, template, permission in PROTOCOL_V1_ROUTES:
        expected = _segments(template)
        if len(expected) != len(segments):
            continue
        params: dict[str, str] = {}
        fits = True
        for got, want in zip(segments, expected, strict=True):
            if want.startswith("{") and want.endswith("}"):
                params[want[1:-1]] = got
            elif got != want:
                fits = False
                break
        if not fits or route_method != method:
            continue
        return _Match(method=route_method, template=template, permission=permission, params=params)
    return None


def _path_known(raw_path: str) -> bool:
    segments = _segments(raw_path)
    for _method, template, _permission in PROTOCOL_V1_ROUTES:
        expected = _segments(template)
        if len(expected) != len(segments):
            continue
        fits = True
        for got, want in zip(segments, expected, strict=True):
            if want.startswith("{") and want.endswith("}"):
                continue
            if got != want:
                fits = False
                break
        if fits:
            return True
    return False


def _segments(raw_path: str) -> list[str]:
    path = raw_path.split("?", 1)[0]
    if path.startswith("/"):
        path = path[1:]
    if path.endswith("/"):
        path = path[:-1]
    if not path:
        return []
    return path.split("/")


def _bearer(headers: Mapping[str, str]) -> str | None:
    raw = headers.get("authorization", "")
    if not raw:
        return None
    scheme, _, value = raw.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = value.strip()
    if not token.startswith("sst_"):
        return None
    return token


def _namespace_for(matched: _Match, query: str) -> str | None:
    if matched.template == "/v1/health":
        return None
    if matched.template == "/v1/audit":
        return _query_first(query, "ns")
    if "ns" not in matched.params:
        return None
    return unquote(matched.params["ns"])


def _namespace_ok(namespace: str) -> bool:
    try:
        SecretRef(namespace, Scope.PLATFORM, "", "n")
    except InvalidRef:
        return False
    return True


def _ref_from_path(params: Mapping[str, str]) -> SecretRef:
    namespace = unquote(params["ns"])
    scope = Scope(unquote(params["scope"]))
    raw_scope_id = unquote(params["scope_id"])
    scope_id = "" if raw_scope_id == "-" else raw_scope_id
    name = unquote(params["name"])
    return SecretRef(namespace, scope, scope_id, name)


def _same_namespace(ref: SecretRef, namespace: str) -> None:
    if ref.namespace != namespace:
        raise InvalidRef("ref namespace does not match path")


def _query_first(query: str, name: str) -> str | None:
    values = parse_qs(query, keep_blank_values=True).get(name)
    if not values:
        return None
    return values[0]


def _peek_object(body: bytes) -> dict | None:
    if not body:
        return None
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, dict):
        return parsed
    return None


def _object(body: bytes) -> dict:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid json") from exc
    if not isinstance(parsed, dict):
        raise ValueError("body must be an object")
    return parsed


def _named_in_body(
    template: str,
    obj: dict | None,
) -> tuple[str | None, object, str | None]:
    if obj is None:
        return None, None, None
    on_behalf = _optional_claim(obj, "on_behalf_of")
    sub: str | None = None
    roles: object = None
    if (
        template in ("/v1/resolve/{ns}", "/v1/use/{ns}")
        and "sub" in obj
        and obj.get("sub") is not None
    ):
        if "ref" in obj and obj.get("ref") is not None and template == "/v1/use/{ns}":
            sub = None
        else:
            claimed = obj.get("sub")
            if not isinstance(claimed, str) or not claimed.strip():
                raise ValueError("invalid subject")
            sub = claimed.strip()
            roles = obj.get("roles")
    return sub, roles, on_behalf


def _optional_claim(obj: dict, name: str) -> str | None:
    if name not in obj or obj[name] is None:
        return None
    value = obj[name]
    if not isinstance(value, str):
        raise ValueError("invalid request")
    text = value.strip()
    if not text:
        return None
    return text


def _identity_conflict(
    verified: VerifiedPerson,
    body_sub: str | None,
    body_roles: object,
    body_on_behalf: str | None,
) -> str | None:
    if body_on_behalf is not None and body_on_behalf.lower() != verified.sub:
        return "mismatch"
    if body_sub is not None and body_sub.lower() != verified.sub:
        return "mismatch"
    if body_roles is None:
        return None
    if not isinstance(body_roles, list) or any(not isinstance(role, str) for role in body_roles):
        return "invalid"
    if not set(body_roles) <= set(verified.roles):
        return "mismatch"
    return None


def _subject_fields(obj: dict) -> tuple[str, list[str]]:
    sub = obj.get("sub")
    roles = obj.get("roles")
    if not isinstance(sub, str) or not sub.strip():
        raise ValueError("invalid subject")
    if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles):
        raise ValueError("invalid roles")
    return sub.strip(), list(roles)


def _purpose_hint(body: bytes) -> str | None:
    obj = _peek_object(body)
    if obj is None:
        return None
    purpose = obj.get("purpose")
    if not isinstance(purpose, str):
        return None
    try:
        validate_purpose(purpose)
    except ValueError:
        return None
    return purpose


def _ref_hint(matched: _Match, request: CoreRequest) -> str | None:
    if "name" in matched.params:
        try:
            return _ref_from_path(matched.params).key()
        except (InvalidRef, ValueError):
            return None
    obj = _peek_object(request.body)
    if obj is not None and isinstance(obj.get("ref"), dict):
        try:
            ref = ref_from_json(obj["ref"])
        except InvalidRef:
            return None
        key = ref.key()
        if len(key) <= _MAX_AUDIT_REF:
            return key
    if matched.template == "/v1/audit":
        ref_text = _query_first(request.query, "ref")
        if ref_text and len(ref_text) <= _MAX_AUDIT_REF:
            return ref_text
    return None


def _parse_since(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid since") from exc
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise ValueError("invalid since")
    return parsed


def _err(code: str, detail: str) -> CoreResponse:
    return CoreResponse(ERROR_STATUS[code], {"code": code, "detail": detail})


def _store_error(exc: Exception) -> CoreResponse:
    if isinstance(exc, (InvalidRef, InvalidFields, ValueError)):
        return _err("invalid", "invalid request")
    if isinstance(exc, SecretNotFound):
        return _err("not_found", "not found")
    if isinstance(exc, SecretInUse):
        return _err("in_use", "secret is in use")
    if isinstance(exc, PermissionDenied):
        return _err("permission", "permission denied")
    if isinstance(exc, SecretUnreadable):
        return _err("unreadable", "unreadable")
    _LOG.warning("unavailable: %s", type(exc).__name__)
    return _err("unavailable", "unavailable")
