"""One-time form request handler (GET/POST → HTML).

Derived from stdio-box src/stdio_box/forms.py (Apache-2.0). Modified:
framework-agnostic FormRequest/FormResponse, issued_for binding, ru/en page texts.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from keystone_secrets.crypto import INFO_FORM_CSRF, derive
from keystone_secrets.forms.links import FormLink, FormLinkStore, LinkNotFound, link_id, token_hash
from keystone_secrets.forms.page import (
    SECURITY_HEADERS,
    pick_lang,
    render_form,
    render_message,
    render_page,
    text,
)

logger = logging.getLogger("keystone_secrets.forms")

_MAX_BODY = 16 * 1024
_POSTS_PER_MINUTE = 60
_WINDOW_SECONDS = 60.0
_PORT = re.compile(r":\d+\Z")

SaveHandler = Callable[[FormLink, dict[str, str]], Awaitable["Saved | Rejected"]]

_PROCESS_CSRF_KEY: bytes | None = None


@dataclass(frozen=True)
class FormRequest:
    """Incoming form HTTP request.

    The hosting service must read the body stream with a hard stop after
    16 KiB + 1 byte so oversized bodies are not buffered whole in memory.
    """

    method: str
    headers: Mapping[str, str]
    cookies: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class FormResponse:
    status: int
    html: str
    headers: Mapping[str, str]


@dataclass(frozen=True)
class Saved:
    message_ru: str = ""
    message_en: str = ""


@dataclass(frozen=True)
class Rejected:
    notice_ru: str
    notice_en: str


def form_csrf_key(master_key: str | None) -> bytes:
    """Derive the form CSRF key, or a random 32-byte key when no master key exists."""
    global _PROCESS_CSRF_KEY
    if master_key is not None:
        return derive(master_key, b"", INFO_FORM_CSRF)
    if _PROCESS_CSRF_KEY is None:
        _PROCESS_CSRF_KEY = os.urandom(32)
    return _PROCESS_CSRF_KEY


class _Limiter:
    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._times: deque[float] = deque()
        self._lock = threading.Lock()
        self._clock = clock or time.monotonic

    def allow(self, now: float | None = None) -> bool:
        moment = self._clock() if now is None else now
        with self._lock:
            cutoff = moment - _WINDOW_SECONDS
            while self._times and self._times[0] <= cutoff:
                self._times.popleft()
            if len(self._times) >= _POSTS_PER_MINUTE:
                return False
            self._times.append(moment)
            return True


class FormHandler:
    def __init__(
        self,
        *,
        links: FormLinkStore,
        specs: Mapping[str, object],
        csrf_key: bytes,
        public_base_url: str,
        path_prefix: str,
        cookie_name: str = "__Host-ks_form",
        extra_hosts: Collection[str] = ("127.0.0.1", "localhost"),
        limiter_clock: Callable[[], float] | None = None,
    ) -> None:
        from keystone_secrets.forms.spec import FormSpec

        self._links = links
        self._specs: dict[str, FormSpec] = {}
        for key, spec in specs.items():
            if not isinstance(spec, FormSpec):
                raise TypeError("specs values must be FormSpec instances")
            self._specs[key] = spec
        self._csrf_key = csrf_key
        self._public_base_url = public_base_url
        self._path_prefix = path_prefix
        self._cookie_name = cookie_name
        self._extra_hosts = frozenset(extra_hosts)
        self._limiter = _Limiter(clock=limiter_clock)

    async def handle(
        self,
        token: str,
        request: FormRequest,
        *,
        viewer: str | None,
        shown: Mapping[str, str] | None,
        save: SaveHandler,
        lang: str | None = None,
    ) -> FormResponse:
        resolved_lang = pick_lang(lang, request.headers.get("accept-language"))
        if not _host_allowed(request.headers, self._public_base_url, self._extra_hosts):
            return self._message("misdirected", 421, resolved_lang)
        method = request.method.upper()
        if method == "GET":
            return await self._get(token, request, viewer=viewer, shown=shown, lang=resolved_lang)
        if method == "POST":
            return await self._post(
                token,
                request,
                viewer=viewer,
                shown=shown,
                save=save,
                lang=resolved_lang,
            )
        return self._message("method_not_allowed", 405, resolved_lang)

    async def _get(
        self,
        token: str,
        request: FormRequest,
        *,
        viewer: str | None,
        shown: Mapping[str, str] | None,
        lang: str,
    ) -> FormResponse:
        link, spec = await self._resolve_link(token, viewer)
        if link is None or spec is None:
            return self._invalid(lang)
        nonce = secrets.token_urlsafe(16)
        csrf = _form_csrf(self._csrf_key, token, nonce)
        body = render_form(
            spec,
            path_prefix=self._path_prefix,
            token=token,
            csrf=csrf,
            shown=dict(shown or {}),
            lang=lang,
        )
        title = text(lang, "page_entry")
        html = render_page(body, title=title, tone="tone-entry", lang=lang)
        headers = dict(SECURITY_HEADERS)
        headers["Set-Cookie"] = _cookie_header(self._cookie_name, nonce)
        self._log(token, "issued", 200)
        return FormResponse(200, html, headers)

    async def _post(
        self,
        token: str,
        request: FormRequest,
        *,
        viewer: str | None,
        shown: Mapping[str, str] | None,
        save: SaveHandler,
        lang: str,
    ) -> FormResponse:
        link, spec = await self._resolve_link(token, viewer)
        if link is None or spec is None:
            return self._invalid(lang)
        assert spec is not None
        if not _origin_ok(request.headers, self._public_base_url):
            self._log(token, "rejected_origin", 400)
            return self._message("rejected", 400, lang)
        nonce = request.cookies.get(self._cookie_name, "")
        if not nonce:
            self._log(token, "rejected_cookie", 400)
            return self._message("rejected", 400, lang)
        submitted = _parse_form_body(request.body, request.headers)
        if submitted is None:
            self._log(token, "rejected_body", 400)
            return self._message("rejected", 400, lang)
        csrf = submitted.get("csrf", "")
        expected = _form_csrf(self._csrf_key, token, nonce)
        if not _same(expected, csrf):
            self._log(token, "rejected_csrf", 400)
            return self._message("rejected", 400, lang)
        secret_values = _secret_values(submitted, spec)
        if secret_values is None:
            self._log(token, "rejected_fields", 400)
            return self._message("rejected", 400, lang)
        if not self._limiter.allow():
            self._log(token, "rate_limited", 429)
            return self._message("too_fast", 429, lang)
        try:
            outcome = await save(link, secret_values)
        except Exception:
            self._log(token, "save_error", 500)
            raise
        if isinstance(outcome, Saved):
            try:
                await self._links.consume(token)
            except LinkNotFound:
                self._log(token, "consumed_race", 404)
                return self._invalid(lang)
            message = outcome.message_ru if lang == "ru" else outcome.message_en
            if not message:
                message = text(lang, "saved_default")
            html = render_page(
                render_message(message),
                title=text(lang, "page_saved"),
                tone="tone-done",
                lang=lang,
            )
            self._log(token, "saved", 200)
            return FormResponse(200, html, dict(SECURITY_HEADERS))
        if isinstance(outcome, Rejected):
            notice = outcome.notice_ru if lang == "ru" else outcome.notice_en
            try:
                attempts = await self._links.fail(token)
            except LinkNotFound:
                self._log(token, "fail_race", 404)
                return self._invalid(lang)
            if attempts >= 5:
                self._log(token, "exhausted", 410)
                return self._message("too_many", 410, lang)
            csrf_new = _form_csrf(self._csrf_key, token, nonce)
            body = render_form(
                spec,
                path_prefix=self._path_prefix,
                token=token,
                csrf=csrf_new,
                shown=dict(shown or {}),
                lang=lang,
                notice=notice,
            )
            html = render_page(body, title=text(lang, "page_entry"), tone="tone-entry", lang=lang)
            self._log(token, "rejected_save", 422)
            return FormResponse(422, html, dict(SECURITY_HEADERS))
        raise TypeError("save handler must return Saved or Rejected")

    async def _resolve_link(
        self, token: str, viewer: str | None
    ) -> tuple[FormLink | None, object | None]:
        link = await self._links.peek(token)
        if link is None:
            return None, None
        if link.issued_for is not None and (viewer is None or viewer != link.issued_for):
            return None, None
        spec = self._specs.get(link.form)
        if spec is None:
            return None, None
        return link, spec

    def _invalid(self, lang: str) -> FormResponse:
        html = render_page(
            render_message(text(lang, "invalid_link")),
            title=text(lang, "page_entry"),
            tone="tone-stop",
            lang=lang,
        )
        return FormResponse(404, html, dict(SECURITY_HEADERS))

    def _message(self, key: str, status: int, lang: str) -> FormResponse:
        tone = "tone-stop" if status >= 400 else "tone-done"
        html = render_page(
            render_message(text(lang, key)),
            title=text(lang, "page_entry"),
            tone=tone,
            lang=lang,
        )
        return FormResponse(status, html, dict(SECURITY_HEADERS))

    def _log(self, token: str, outcome: str, status: int) -> None:
        logger.info("form link_id=%s outcome=%s status=%s", link_id(token), outcome, status)


def _form_csrf(csrf_key: bytes, token: str, nonce: str) -> str:
    material = (token_hash(token) + nonce).encode("utf-8")
    return hmac.new(csrf_key, material, hashlib.sha256).hexdigest()


def _cookie_header(name: str, nonce: str) -> str:
    return f"{name}={nonce}; Path=/; Secure; HttpOnly; SameSite=Strict"


def _parse_form_body(body: bytes, headers: Mapping[str, str]) -> dict[str, str] | None:
    media = headers.get("content-type", "")
    if media.split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return None
    declared = headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > _MAX_BODY:
                return None
        except ValueError:
            return None
    if len(body) > _MAX_BODY:
        return None
    try:
        text_body = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    pairs = parse_qsl(text_body, keep_blank_values=True, strict_parsing=False)
    seen: dict[str, str] = {}
    for key, value in pairs:
        if key in seen:
            return None
        seen[key] = value
    return seen


def _secret_values(submitted: Mapping[str, str], spec: object) -> dict[str, str] | None:
    from keystone_secrets.forms.spec import FormSpec

    assert isinstance(spec, FormSpec)
    secret_fields = [f for f in spec.fields if f.secret]
    secret_names = [f.name for f in secret_fields]
    allowed = set(secret_names) | {"csrf"}
    if set(submitted) != allowed:
        return None
    by_name = {f.name: f for f in secret_fields}
    values: dict[str, str] = {}
    for name in secret_names:
        value = submitted[name]
        field = by_name[name]
        if value == "" or len(value) > field.max_length or "\r" in value or "\n" in value:
            return None
        values[name] = value
    return values


def _origin_ok(headers: Mapping[str, str], public_base_url: str) -> bool:
    raw = headers.get("origin")
    if raw is None or raw.strip().lower() == "null":
        return False
    return _origin(raw) == _origin(public_base_url)


def _origin(value: str) -> str | None:
    parsed = urlsplit(value.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        return None
    host = parsed.hostname.lower()
    port = parsed.port
    if (
        port is None
        or (parsed.scheme == "https" and port == 443)
        or (parsed.scheme == "http" and port == 80)
    ):
        return f"{parsed.scheme}://{host}"
    return f"{parsed.scheme}://{host}:{port}"


def _host_allowed(
    headers: Mapping[str, str],
    public_base_url: str,
    extra_hosts: Collection[str],
) -> bool:
    host = _hostname(headers.get("host"))
    public = _hostname(urlsplit(public_base_url).hostname)
    allowed = set(extra_hosts)
    if public is not None:
        allowed.add(public)
    if host is None or host not in allowed:
        return False
    if "x-forwarded-host" not in headers:
        return True
    forwarded = _hostname(headers.get("x-forwarded-host", "").split(",")[0])
    return forwarded is not None and public is not None and forwarded == public


def _hostname(host_header: str | None) -> str | None:
    if host_header is None:
        return None
    value = host_header.strip().lower()
    if not value:
        return None
    if value.startswith("["):
        end = value.find("]")
        if end <= 1:
            return None
        rest = value[end + 1 :]
        if rest and _PORT.fullmatch(rest) is None:
            return None
        return value[1:end]
    if value.count(":") > 1:
        return None
    if ":" in value:
        name, port = value.rsplit(":", 1)
        if not name or not port.isdigit():
            return None
        return name
    return value


def _same(expected: str, got: str) -> bool:
    if len(got) != len(expected):
        hmac.compare_digest(expected, expected)
        return False
    return hmac.compare_digest(expected, got)
