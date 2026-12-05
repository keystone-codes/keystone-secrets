"""FormHandler: host, origin, cookie, CSRF, and saving."""

from __future__ import annotations

import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.forms import (
    SECURITY_HEADERS,
    FormField,
    FormHandler,
    FormRequest,
    FormSpec,
    Rejected,
    Saved,
    SqliteFormLinks,
    form_csrf_key,
    link_id,
)
from keystone_secrets.forms.links import token_hash
from keystone_secrets.protocol import Actor, Scope, SecretRef

ORIGIN = "https://box.example"
TOKEN_VALUE = "entered-token-value"
OLD_VALUE = "previous-token-value"
FORM_KEY = "demo"
SECRET_FIELD = "API_TOKEN"
OPEN_FIELD = "OPEN_VAL"


def _key() -> str:
    return secrets.token_urlsafe(32)


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


def _spec() -> FormSpec:
    return FormSpec(
        title_ru="Тестовая служба",
        title_en="Test Service",
        lede_ru="Введите секрет для этой учётной записи.",
        lede_en="Enter the secret for this account.",
        fields=(
            FormField(
                name=SECRET_FIELD,
                label_ru="Токен API",
                label_en="API token",
                secret=True,
                max_length=128,
            ),
            FormField(
                name=OPEN_FIELD,
                label_ru="Открытое поле",
                label_en="Open field",
                secret=False,
            ),
        ),
    )


def _handler(
    links: SqliteFormLinks,
    *,
    limiter_clock: object | None = None,
) -> FormHandler:
    kwargs: dict = {}
    if limiter_clock is not None:
        kwargs["limiter_clock"] = limiter_clock
    return FormHandler(
        links=links,
        specs={FORM_KEY: _spec()},
        csrf_key=form_csrf_key(_key()),
        public_base_url=ORIGIN,
        path_prefix="/creds/",
        cookie_name="__Host-ks_form",
        **kwargs,
    )


async def _open_links(tmp_path: Path, clock: _Clock | None = None) -> SqliteFormLinks:
    path = tmp_path / "forms.sqlite3"
    return await SqliteFormLinks.open(path, clock=clock or _Clock())


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
    assert match is not None
    return match.group(1)


def _hdr(headers: dict[str, str], name: str) -> str:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    raise KeyError(name)


def _nonce(response_headers: dict[str, str]) -> str:
    header = _hdr(response_headers, "set-cookie")
    pair = header.split(";", 1)[0]
    name, _, value = pair.partition("=")
    assert name == "__Host-ks_form"
    return value


def _get_headers(**extra: str) -> dict[str, str]:
    base = {"host": "box.example"}
    for key, value in extra.items():
        base[key.replace("_", "-")] = value
    return base


async def _get(handler: FormHandler, token: str, **header_kw: str):
    req = FormRequest("GET", _get_headers(**header_kw), {}, b"")
    return await handler.handle(
        token, req, viewer=None, shown={OPEN_FIELD: "shown-val"}, save=_noop
    )


async def _form(handler: FormHandler, token: str):
    resp = await _get(handler, token, origin=ORIGIN)
    assert resp.status == 200
    return _nonce(dict(resp.headers)), _csrf(resp.html)


async def _noop(*_a, **_k) -> Saved:
    return Saved()


async def _submit(
    handler: FormHandler,
    token: str,
    nonce: str,
    csrf: str,
    save,
    *,
    fields: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    cookies: dict[str, str] | None = None,
):
    data = {"csrf": csrf, SECRET_FIELD: TOKEN_VALUE}
    if fields is not None:
        data = fields
    if body is None:
        body = "&".join(f"{k}={v}" for k, v in data.items()).encode()
    hdrs = headers or {
        "host": "box.example",
        "origin": ORIGIN,
        "content-type": "application/x-www-form-urlencoded",
        "content-length": str(len(body)),
    }
    jar = cookies if cookies is not None else {"__Host-ks_form": nonce}
    req = FormRequest("POST", hdrs, jar, body)
    return await handler.handle(
        token,
        req,
        viewer=None,
        shown={OPEN_FIELD: "shown-val"},
        save=save,
    )


def _assert_security(headers: dict[str, str]) -> None:
    for name, value in SECURITY_HEADERS.items():
        key = name.lower()
        assert headers.get(key) == value or headers.get(name) == value


@pytest.mark.asyncio
async def test_get_does_not_consume(tmp_path: Path) -> None:
    clock = _Clock()
    links = await _open_links(tmp_path, clock)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    first = await _get(handler, token)
    second = await _get(handler, token)
    assert first.status == 200
    assert second.status == 200
    cookie = _hdr(dict(first.headers), "set-cookie").lower()
    assert "secure" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/" in cookie
    assert "domain=" not in cookie
    assert await links.peek(token) is not None


@pytest.mark.asyncio
async def test_invalid_links_look_the_same(tmp_path: Path) -> None:
    clock = _Clock()
    links = await _open_links(tmp_path, clock)
    handler = _handler(links)
    token_expired = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    clock.now += timedelta(seconds=901)
    token_consumed = await links.create(
        "profile:other",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    await links.consume(token_consumed)
    token_unknown_form = await links.create(
        "profile:unknown",
        "no-such-form",
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    unknown = await _get(handler, "not-a-real-token")
    expired = await _get(handler, token_expired)
    consumed = await _get(handler, token_consumed)
    bad_form = await _get(handler, token_unknown_form)
    assert unknown.status == 404
    assert unknown.html == expired.html == consumed.html == bad_form.html


@pytest.mark.asyncio
async def test_post_requires_origin_cookie_csrf(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    saved_values: list[dict] = []

    async def save(_link, values: dict[str, str]) -> Saved:
        saved_values.append(values)
        return Saved()

    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    nonce, csrf = await _form(handler, token)
    body = f"csrf={csrf}&{SECRET_FIELD}={TOKEN_VALUE}".encode()
    missing_origin = await _submit(
        handler,
        token,
        nonce,
        csrf,
        save,
        headers={
            "host": "box.example",
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce}",
        },
        body=body,
    )
    foreign = await _submit(
        handler,
        token,
        nonce,
        csrf,
        save,
        headers={
            "host": "box.example",
            "origin": "https://evil.example",
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce}",
        },
        body=body,
    )
    no_cookie = await _submit(
        handler,
        token,
        nonce,
        csrf,
        save,
        headers={
            "host": "box.example",
            "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded",
        },
        body=body,
        cookies={},
    )
    bad_csrf = await _submit(
        handler,
        token,
        nonce,
        csrf[:-1] + ("a" if csrf[-1] != "a" else "b"),
        save,
    )
    for response in (missing_origin, foreign, no_cookie, bad_csrf):
        assert response.status == 400
        assert "could not be accepted" in response.html or "не удалось принять" in response.html
    assert not saved_values


@pytest.mark.asyncio
async def test_rejects_unknown_and_nonsecret_fields(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    nonce, csrf = await _form(handler, token)
    unknown = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        fields={"csrf": csrf, SECRET_FIELD: TOKEN_VALUE, "OTHER": "x"},
    )
    public = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        fields={"csrf": csrf, SECRET_FIELD: TOKEN_VALUE, OPEN_FIELD: "x"},
    )
    assert unknown.status == 400
    assert public.status == 400


@pytest.mark.asyncio
async def test_successful_submit_saves_and_consumes(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    store_path = tmp_path / "secrets.sqlite3"
    store = await LocalSqliteStore.open(master_key=_key(), path=store_path)
    handler = _handler(links)
    ref = SecretRef("keystone", Scope.CLIENT, "main", "cred")
    stored: dict[str, str] = {}

    async def save(_link, values: dict[str, str]) -> Saved:
        stored.update(values)
        await store.put(ref, values, actor=Actor(service="test"))
        return Saved()

    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    nonce, csrf = await _form(handler, token)
    saved = await _submit(handler, token, nonce, csrf, save)
    again = await _get(handler, token)
    assert saved.status == 200
    assert "Saved" in saved.html or "Сохранено" in saved.html
    assert again.status == 404
    assert stored == {SECRET_FIELD: TOKEN_VALUE}
    assert await links.peek(token) is None
    await store.close()


@pytest.mark.asyncio
async def test_failed_check_keeps_link_and_counts(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )

    async def reject(_link, _values) -> Rejected:
        return Rejected(
            notice_ru="Не принято.",
            notice_en="Values were not accepted (HTTP 401).",
        )

    nonce, csrf = await _form(handler, token)
    statuses = []
    for _ in range(4):
        response = await _submit(handler, token, nonce, csrf, reject)
        statuses.append(response.status)
        assert "not accepted" in response.html or "Не принято" in response.html
        assert await links.peek(token) is not None
    last = await _submit(handler, token, nonce, csrf, reject)
    assert statuses == [422, 422, 422, 422]
    assert last.status == 410
    assert await links.peek(token) is None
    _assert_security(dict(last.headers))


@pytest.mark.asyncio
async def test_save_exception_keeps_link(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )

    async def boom(_link, _values) -> Saved:
        raise RuntimeError("storage down")

    before = await links.peek(token)
    assert before is not None and before.attempts == 0
    nonce, csrf = await _form(handler, token)
    with pytest.raises(RuntimeError, match="storage down"):
        await _submit(handler, token, nonce, csrf, boom)
    after = await links.peek(token)
    assert after is not None and after.attempts == 0


@pytest.mark.asyncio
async def test_form_page_is_self_contained(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    opened = await _get(handler, token, **{"accept-language": "en"})
    html = opened.html
    lowered = html.lower()
    assert opened.status == 200
    assert "<script" not in lowered
    assert "<link" not in lowered
    assert "url(" not in lowered
    assert "@import" not in lowered
    assert 'src="' not in lowered
    assert "<h1>Test Service</h1>" in html
    assert "API token" in html
    assert 'value="shown-val"' in html
    assert 'type="password"' in html
    assert 'autocomplete="off"' in html
    assert f'name="{SECRET_FIELD}"' in html
    assert 'value="shown-val" readonly' in html


@pytest.mark.asyncio
async def test_headers(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )

    async def reject(_link, _values) -> Rejected:
        return Rejected(notice_ru="Нет", notice_en="No")

    ok = await _get(handler, token)
    missing = await _get(handler, "not-a-real-token")
    nonce, csrf = _nonce(dict(ok.headers)), _csrf(ok.html)
    rejected = await _submit(handler, token, nonce, csrf, reject)
    assert ok.status == 200
    assert missing.status == 404
    assert rejected.status == 422
    for response in (ok, missing, rejected):
        _assert_security(dict(response.headers))


@pytest.mark.asyncio
async def test_request_as_nginx_sends_it(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    proxy = {
        "host": "127.0.0.1",
        "x-forwarded-host": "box.example",
    }
    opened = await _get(handler, token, **proxy)
    assert opened.status == 200
    nonce, csrf = _nonce(dict(opened.headers)), _csrf(opened.html)
    saved: list[str] = []

    async def save(_link, values: dict[str, str]) -> Saved:
        saved.append(values[SECRET_FIELD])
        return Saved()

    body = f"csrf={csrf}&{SECRET_FIELD}={TOKEN_VALUE}".encode()
    response = await _submit(
        handler,
        token,
        nonce,
        csrf,
        save,
        headers={
            **proxy,
            "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce}",
        },
        body=body,
    )
    assert response.status == 200
    assert saved == [TOKEN_VALUE]


@pytest.mark.asyncio
async def test_host_guard(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    attacker = await _get(handler, token, host="attacker.example")
    forwarded = await _get(
        handler,
        token,
        host="127.0.0.1",
        x_forwarded_host="attacker.example",
    )
    assert attacker.status == 421
    assert forwarded.status == 421


@pytest.mark.asyncio
async def test_origin_null_rejected(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    opened = await _get(handler, token)
    assert _hdr(dict(opened.headers), "referrer-policy") == "same-origin"
    nonce, csrf = _nonce(dict(opened.headers)), _csrf(opened.html)
    body = f"csrf={csrf}&{SECRET_FIELD}={TOKEN_VALUE}".encode()
    rejected = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        headers={
            "host": "box.example",
            "origin": "null",
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce}",
        },
        body=body,
    )
    assert rejected.status == 400


@pytest.mark.asyncio
async def test_rate_limit(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    tick = 0.0

    def clock() -> float:
        return tick

    handler = _handler(links, limiter_clock=clock)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    nonce, csrf = await _form(handler, token)

    async def save(_link, _values) -> Saved:
        return Saved()

    for _ in range(60):
        tick += 0.01
        response = await _submit(handler, token, nonce, csrf, save)
        assert response.status == 200
        token = await links.create(
            "profile:main",
            FORM_KEY,
            issued_for=None,
            context=None,
            created_by="test",
            secret_fields=[SECRET_FIELD],
        )
        nonce, csrf = await _form(handler, token)
    tick += 0.01
    over = await _submit(handler, token, nonce, csrf, save)
    assert over.status == 429
    _assert_security(dict(over.headers))


@pytest.mark.asyncio
async def test_no_secret_in_logs(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    caplog.set_level(logging.DEBUG, logger="keystone_secrets.forms")
    viewer_secret = "viewer-user-id"
    saved_token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    rejected_token = await links.create(
        "profile:other",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    rejected_value = "rejected-token-value"

    async def save_saved(_link, values: dict[str, str]) -> Saved:
        assert values[SECRET_FIELD] == TOKEN_VALUE
        return Saved()

    async def save_rejected(_link, values: dict[str, str]) -> Rejected:
        assert values[SECRET_FIELD] == rejected_value
        return Rejected(notice_ru="Нет", notice_en="No")

    nonce, csrf = await _form(handler, saved_token)
    ok = await _submit(handler, saved_token, nonce, csrf, save_saved)
    req = FormRequest(
        "GET",
        _get_headers(),
        {},
        b"",
    )
    await handler.handle(
        rejected_token,
        req,
        viewer=viewer_secret,
        shown={},
        save=save_rejected,
    )
    bad_nonce, bad_csrf = await _form(handler, rejected_token)
    bad = await _submit(
        handler,
        rejected_token,
        bad_nonce,
        bad_csrf,
        save_rejected,
        fields={"csrf": bad_csrf, SECRET_FIELD: rejected_value},
    )
    assert ok.status == 200
    assert bad.status == 422
    text = caplog.text
    assert TOKEN_VALUE not in text
    assert rejected_value not in text
    assert viewer_secret not in text
    assert saved_token not in text
    assert link_id(saved_token) in text


@pytest.mark.asyncio
async def test_issued_for_other_viewer_is_404(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for="u1",
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    dead = await _get(handler, "dead-token")
    for viewer in ("u2", None):
        req = FormRequest("GET", _get_headers(), {}, b"")
        response = await handler.handle(
            token,
            req,
            viewer=viewer,
            shown={},
            save=_noop,
        )
        assert response.status == 404
        assert response.html == dead.html
        assert "set-cookie" not in {k.lower() for k in response.headers}
    req = FormRequest("GET", _get_headers(), {}, b"")
    ok = await handler.handle(token, req, viewer="u1", shown={}, save=_noop)
    assert ok.status == 200


@pytest.mark.asyncio
async def test_issued_for_none_ignores_viewer(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    req = FormRequest("GET", _get_headers(), {}, b"")
    response = await handler.handle(token, req, viewer="anyone", shown={}, save=_noop)
    assert response.status == 200


@pytest.mark.asyncio
async def test_new_link_extinguishes_previous(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    first = await links.create(
        "target:a",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    second = await links.create(
        "target:a",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    other = await links.create(
        "target:b",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    assert await links.peek(first) is None
    assert await links.peek(second) is not None
    assert await links.peek(other) is not None


@pytest.mark.asyncio
async def test_context_rejects_secret_field_name(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    with pytest.raises(ValueError):
        await links.create(
            "profile:main",
            FORM_KEY,
            issued_for=None,
            context={SECRET_FIELD: "leak"},
            created_by="test",
            secret_fields=[SECRET_FIELD],
        )
    huge = {"x": "y" * (16 * 1024)}
    with pytest.raises(ValueError):
        await links.create(
            "profile:main",
            FORM_KEY,
            issued_for=None,
            context=huge,
            created_by="test",
            secret_fields=[],
        )


@pytest.mark.asyncio
async def test_ttl_and_clock(tmp_path: Path) -> None:
    clock = _Clock()
    links = await _open_links(tmp_path, clock)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        ttl=900,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    assert await links.peek(token) is not None
    clock.now += timedelta(seconds=901)
    assert await links.peek(token) is None


@pytest.mark.asyncio
async def test_purge(tmp_path: Path) -> None:
    clock = _Clock()
    links = await _open_links(tmp_path, clock)
    old = await links.create(
        "old",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    await links.consume(old)
    clock.now += timedelta(seconds=901)
    expired_tok = await links.create(
        "expired",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    clock.now += timedelta(seconds=901)
    assert await links.peek(expired_tok) is None
    live = await links.create(
        "live",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    cutoff = clock.now
    deleted = await links.purge(cutoff)
    assert deleted >= 2
    assert await links.peek(live) is not None


@pytest.mark.asyncio
async def test_lang_ru_en(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    handler = _handler(links)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    req_ru = FormRequest("GET", _get_headers(), {}, b"")
    ru = await handler.handle(token, req_ru, viewer=None, shown={}, save=_noop, lang="ru")
    assert 'lang="ru"' in ru.html
    assert "Тестовая служба" in ru.html
    req_al = FormRequest("GET", _get_headers(accept_language="ru-RU,en"), {}, b"")
    al = await handler.handle(token, req_al, viewer=None, shown={}, save=_noop)
    assert 'lang="ru"' in al.html
    req_de = FormRequest("GET", _get_headers(accept_language="de"), {}, b"")
    en = await handler.handle(token, req_de, viewer=None, shown={}, save=_noop)
    assert 'lang="en"' in en.html
    assert "Test Service" in en.html


def test_csrf_key_without_master_key() -> None:
    import keystone_secrets.forms.handler as mod

    mod._PROCESS_CSRF_KEY = None
    first = form_csrf_key(None)
    assert len(first) == 32
    assert form_csrf_key(None) == first
    mod._PROCESS_CSRF_KEY = None
    second = form_csrf_key(None)
    assert len(second) == 32
    assert first != second
    key = _key()
    assert form_csrf_key(key) == form_csrf_key(key)


@pytest.mark.asyncio
async def test_token_hash_only_at_rest(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    token = await links.create(
        "profile:main",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    import sqlite3

    conn = sqlite3.connect(tmp_path / "forms.sqlite3")
    rows = conn.execute("SELECT token_hash FROM secret_form_links").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == token_hash(token)
    assert token not in rows[0][0]


@pytest.mark.asyncio
async def test_rejects_body_too_large_and_bad_fields(tmp_path: Path) -> None:
    links = await _open_links(tmp_path)
    spec = FormSpec(
        title_ru="T",
        title_en="T",
        fields=(FormField("S", "a", "b", secret=True, max_length=4),),
    )
    handler = FormHandler(
        links=links,
        specs={FORM_KEY: spec},
        csrf_key=form_csrf_key(_key()),
        public_base_url=ORIGIN,
        path_prefix="/f/",
    )
    token = await links.create(
        "t",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=["S"],
    )
    nonce, csrf = await _form(handler, token)
    long_body = ("csrf=" + csrf + "&S=" + "x" * 5).encode()
    too_long = await _submit(handler, token, nonce, csrf, _noop, body=long_body)
    assert too_long.status == 400
    wide = _spec()
    # Field limit must exceed the body, or a missing body cap still returns 400.
    huge_spec = FormSpec(
        title_ru=wide.title_ru,
        title_en=wide.title_en,
        lede_ru=wide.lede_ru,
        lede_en=wide.lede_en,
        fields=tuple(
            FormField(
                name=field.name,
                label_ru=field.label_ru,
                label_en=field.label_en,
                secret=field.secret,
                max_length=65536 if field.secret else field.max_length,
            )
            for field in wide.fields
        ),
    )
    huge_handler = FormHandler(
        links=links,
        specs={FORM_KEY: huge_spec},
        csrf_key=form_csrf_key(_key()),
        public_base_url=ORIGIN,
        path_prefix="/creds/",
    )
    nonce2, csrf2 = await _form(huge_handler, token)
    saves: list[int] = []

    async def track_save(_link, _values) -> Saved:
        saves.append(1)
        return Saved()

    prefix = f"csrf={csrf2}&{SECRET_FIELD}="
    pad = "x" * (16 * 1024 + 1 - len(prefix))
    assert len(prefix) + len(pad) > 16 * 1024
    too_big_body = f"{prefix}{pad}".encode()
    too_big = await _submit(
        huge_handler,
        token,
        nonce2,
        csrf2,
        track_save,
        headers={
            "host": "box.example",
            "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce2}",
        },
        body=too_big_body,
    )
    assert too_big.status == 400
    assert not saves
    dup_body = f"csrf={csrf}&S=a&S=b".encode()
    duplicate = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        headers={
            "host": "box.example",
            "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"__Host-ks_form={nonce}",
        },
        body=dup_body,
    )
    assert duplicate.status == 400
    empty = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        fields={"csrf": csrf, "S": ""},
    )
    assert empty.status == 400
    newline = await _submit(
        handler,
        token,
        nonce,
        csrf,
        _noop,
        fields={"csrf": csrf, "S": "a\nb"},
    )
    assert newline.status == 400
