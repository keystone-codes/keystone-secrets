"""JSON codecs for protocol v1 models.

Field values appear only in `use_response_to_json`. Every other function here
handles references, metadata, and errors.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Mapping

from keystone_secrets.protocol import (
    AuditEvent,
    Binding,
    Health,
    InvalidRef,
    Scope,
    SecretMeta,
    SecretRef,
)

ERROR_STATUS: dict[str, int] = {
    "invalid": 400,
    "no_token": 401,
    "permission": 403,
    "identity_unverified": 403,
    "identity_mismatch": 403,
    "not_found": 404,
    "in_use": 409,
    "too_large": 413,
    "unreadable": 422,
    "unavailable": 503,
}


def ref_to_json(ref: SecretRef) -> dict[str, str]:
    return {
        "namespace": ref.namespace,
        "scope": ref.scope.value,
        "scope_id": ref.scope_id,
        "name": ref.name,
    }


def ref_from_json(obj: object) -> SecretRef:
    if not isinstance(obj, dict):
        raise InvalidRef("ref must be an object")
    try:
        namespace = obj["namespace"]
        scope_raw = obj["scope"]
        scope_id = obj["scope_id"]
        name = obj["name"]
    except KeyError as exc:
        raise InvalidRef("ref is missing a field") from exc
    if not all(isinstance(value, str) for value in (namespace, scope_id, name, scope_raw)):
        raise InvalidRef("ref fields must be strings")
    try:
        scope = Scope(scope_raw)
    except ValueError as exc:
        raise InvalidRef("invalid scope") from exc
    return SecretRef(namespace, scope, scope_id, name)


def meta_to_json(meta: SecretMeta) -> dict[str, object]:
    return {
        "ref": ref_to_json(meta.ref),
        "version": meta.version,
        "state": meta.state,
        "public": dict(meta.public),
        "created_at": _dump_time(meta.created_at),
        "updated_at": _dump_time(meta.updated_at),
        "updated_by": meta.updated_by,
    }


def meta_from_json(obj: object) -> SecretMeta:
    data = _object(obj)
    ref = ref_from_json(data.get("ref"))
    public = data.get("public")
    if not isinstance(public, dict):
        raise ValueError("public must be an object")
    version = data.get("version")
    state = data.get("state")
    updated_by = data.get("updated_by")
    if not isinstance(version, int) or isinstance(version, bool):
        raise ValueError("version must be an integer")
    if not isinstance(state, str) or not isinstance(updated_by, str):
        raise ValueError("meta fields must be strings")
    return SecretMeta(
        ref=ref,
        version=version,
        state=state,
        public=dict(public),
        created_at=_parse_time(data.get("created_at")),
        updated_at=_parse_time(data.get("updated_at")),
        updated_by=updated_by,
    )


def binding_to_json(binding: Binding) -> dict[str, object]:
    return {
        "namespace": binding.namespace,
        "subject": binding.subject,
        "ref": ref_to_json(binding.ref),
        "position": binding.position,
        "created_at": _dump_time(binding.created_at),
        "created_by": binding.created_by,
    }


def binding_from_json(obj: object) -> Binding:
    data = _object(obj)
    namespace = data.get("namespace")
    subject = data.get("subject")
    created_by = data.get("created_by")
    position = data.get("position")
    if not all(isinstance(value, str) for value in (namespace, subject, created_by)):
        raise ValueError("binding fields must be strings")
    if position is not None and (not isinstance(position, int) or isinstance(position, bool)):
        raise ValueError("position must be an integer or null")
    return Binding(
        namespace=namespace,
        subject=subject,
        ref=ref_from_json(data.get("ref")),
        position=position,
        created_at=_parse_time(data.get("created_at")),
        created_by=created_by,
    )


def audit_to_json(event: AuditEvent) -> dict[str, object]:
    return {
        "id": event.id,
        "at": _dump_time(event.at),
        "event": event.event,
        "namespace": event.namespace,
        "ref": event.ref,
        "service": event.service,
        "person_hash": event.person_hash,
        "person_verified": event.person_verified,
        "purpose": event.purpose,
        "outcome": event.outcome,
        "code": event.code,
        "count": event.count,
        "detail": None if event.detail is None else dict(event.detail),
    }


def audit_from_json(obj: object) -> AuditEvent:
    data = _object(obj)
    detail = data.get("detail")
    if detail is not None and not isinstance(detail, dict):
        raise ValueError("detail must be an object or null")
    event_id = data.get("id")
    count = data.get("count")
    if not isinstance(event_id, int) or isinstance(event_id, bool):
        raise ValueError("id must be an integer")
    if not isinstance(count, int) or isinstance(count, bool):
        raise ValueError("count must be an integer")
    verified = data.get("person_verified")
    if not isinstance(verified, bool):
        raise ValueError("person_verified must be a boolean")
    for name in ("event", "service", "outcome"):
        if not isinstance(data.get(name), str):
            raise ValueError(f"{name} must be a string")
    return AuditEvent(
        id=event_id,
        at=_parse_time(data.get("at")),
        event=data["event"],
        namespace=_optional_str(data.get("namespace"), "namespace"),
        ref=_optional_str(data.get("ref"), "ref"),
        service=data["service"],
        person_hash=_optional_str(data.get("person_hash"), "person_hash"),
        person_verified=verified,
        purpose=_optional_str(data.get("purpose"), "purpose"),
        outcome=data["outcome"],
        code=_optional_str(data.get("code"), "code"),
        count=count,
        detail=None if detail is None else dict(detail),
    )


def health_to_json(health: Health) -> dict[str, object]:
    payload: dict[str, object] = {
        "status": health.status,
        "key": health.key,
        "backend": health.backend,
        "schema_version": health.schema_version,
    }
    if health.library_version:
        payload["library_version"] = health.library_version
    return payload


def health_from_json(obj: object) -> Health:
    data = _object(obj)
    version = data.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise ValueError("schema_version must be an integer")
    for name in ("status", "key", "backend"):
        if not isinstance(data.get(name), str):
            raise ValueError(f"{name} must be a string")
    library_version = data.get("library_version", "")
    if library_version is None:
        library_version = ""
    if not isinstance(library_version, str):
        raise ValueError("library_version must be a string")
    return Health(
        status=data["status"],
        key=data["key"],
        backend=data["backend"],
        schema_version=version,
        library_version=library_version,
    )


def use_response_to_json(
    ref: SecretRef,
    version: int,
    fields: Mapping[str, str],
) -> dict[str, object]:
    return {
        "ref": ref_to_json(ref),
        "version": version,
        "fields": dict(fields),
    }


def _object(obj: object) -> dict:
    if not isinstance(obj, dict):
        raise ValueError("expected an object")
    return obj


def _optional_str(value: object, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string or null")
    return value


def _dump_time(value: datetime) -> str:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat()


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("time must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("time must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise ValueError("time must include a timezone")
    return parsed.astimezone(timezone.utc)
