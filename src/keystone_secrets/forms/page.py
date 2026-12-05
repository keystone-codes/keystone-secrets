"""HTML for the one-time secret form (ru/en).

Derived from stdio-box src/stdio_box/form_page.py (Apache-2.0). Modified:
bilingual texts, FormSpec-driven layout, configurable action path prefix.
"""

from __future__ import annotations

from html import escape

from keystone_secrets.forms.spec import FormField, FormSpec

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}

_TEXTS = {
    "ru": {
        "invalid_link": ("Ссылка недействительна. Попросите администратора выдать новую."),
        "rejected": "Форму не удалось принять. Откройте ссылку снова.",
        "too_many": "Слишком много попыток. Попросите администратора выдать новую ссылку.",
        "too_fast": "Слишком часто. Подождите минуту и попробуйте снова.",
        "saved_default": "Сохранено. Можно закрыть страницу.",
        "method_not_allowed": "Метод не разрешён.",
        "misdirected": "Неверный хост запроса.",
        "mark": "Keystone",
        "already_set": "Уже задано",
        "secrets": "Секреты",
        "footnote": "На этой странице их изменить нельзя.",
        "save": "Сохранить",
        "page_saved": "Сохранено",
        "page_entry": "Ввод секрета",
    },
    "en": {
        "invalid_link": "This link is not valid. Ask the administrator for a new one.",
        "rejected": "The form could not be accepted. Open the link again.",
        "too_many": "Too many attempts. Ask the administrator for a new link.",
        "too_fast": "Too many submissions. Wait a minute and try again.",
        "saved_default": "Saved. You can close this page.",
        "method_not_allowed": "Method not allowed.",
        "misdirected": "Misdirected request.",
        "mark": "Keystone",
        "already_set": "Already set",
        "secrets": "Secrets",
        "footnote": "These cannot be changed on this page.",
        "save": "Save",
        "page_saved": "Saved",
        "page_entry": "Credential entry",
    },
}

_DOCUMENT = """\
<!DOCTYPE html>
<html lang="\x00LANG\x00">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>\x00TITLE\x00</title>
<style>
:root {
  color-scheme: light;
  --paper: #efeae2;
  --glow: #fbf8f4;
  --sheet: #f7f4ef;
  --ink: #1c1917;
  --soft: #4a453e;
  --line: #ddd4c8;
  --line-strong: #b7aa9a;
  --accent: #7a3e2e;
  --done: #1f4d3a;
  --focus: #1f4d3a;
  --notice: #f3ebe3;
  --field: #fffcf8;
  --button: #1c1917;
  --button-ink: #f7f4ef;
  --button-hover: #3a332c;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --paper: #12100e;
    --glow: #241f1b;
    --sheet: #1c1916;
    --ink: #f4efe8;
    --soft: #c4b8aa;
    --line: #3a342c;
    --line-strong: #6b5e52;
    --accent: #e4b08a;
    --done: #8fbfa8;
    --focus: #e4d2b0;
    --notice: #2a221c;
    --field: #14110f;
    --button: #f4efe8;
    --button-ink: #1c1916;
    --button-hover: #e4d7c8;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  min-height: 100vh;
  background-color: var(--paper);
  background-image: radial-gradient(ellipse 80% 50% at 50% -10%, var(--glow), transparent 62%);
  color: var(--ink);
  font-family: "Avenir Next", "Segoe UI", system-ui, "Helvetica Neue", "Noto Sans", sans-serif;
  font-size: 16px;
  line-height: 1.5;
}
.sheet {
  width: min(32rem, 100%);
  margin: 8vh auto 3rem;
  padding: 2.5rem 2.25rem 2.15rem;
  background: var(--sheet);
  border: 1px solid var(--line);
  box-shadow: 0 24px 48px -36px rgba(40, 28, 16, .55);
}
.mark {
  margin: 0;
  font-size: .68rem;
  font-weight: 600;
  letter-spacing: .28em;
  text-transform: uppercase;
  color: var(--accent);
}
.rule {
  width: 3.25rem;
  height: 1px;
  margin: .85rem 0 1.6rem;
  background: var(--line-strong);
}
.tone-done,
.tone-stop {
  margin-top: max(8vh, calc(50vh - 11rem));
  margin-bottom: max(3rem, calc(50vh - 11rem));
}
.tone-done .rule { background: var(--done); height: 2px; }
.tone-stop .rule { background: var(--accent); height: 2px; }
h1 {
  margin: 0;
  font-family: "Iowan Old Style", Palatino, "Palatino Linotype", Georgia, serif;
  font-size: 2rem;
  font-weight: 500;
  letter-spacing: -.02em;
  line-height: 1.15;
}
.lede { margin: 1.15rem 0 0; max-width: 38em; }
.notice {
  margin: 1.5rem 0 0;
  padding: .85rem 1rem;
  background: var(--notice);
  border-left: 3px solid var(--accent);
}
form { margin: 0; }
fieldset {
  border: 0;
  margin: 1.85rem 0 0;
  padding: 0;
  min-inline-size: 0;
}
legend {
  padding: 0;
  margin: 0;
  font-size: .72rem;
  font-weight: 600;
  letter-spacing: .14em;
  text-transform: uppercase;
  color: var(--soft);
}
.field { margin-top: 1.15rem; }
label { display: block; }
.hint { display: block; }
.name {
  display: block;
  margin-top: .12rem;
  color: var(--soft);
  font-family: ui-monospace, "SF Mono", "Segoe UI Mono", Menlo, Consolas, monospace;
  font-size: .75rem;
}
input {
  display: block;
  width: 100%;
  margin-top: .45rem;
  padding: .7rem .8rem;
  border: 1px solid var(--line-strong);
  border-radius: 2px;
  background: var(--field);
  color: var(--ink);
  font: inherit;
  font-size: 1rem;
}
input[readonly] {
  margin-top: .2rem;
  padding: .35rem 0 .5rem;
  border: 0;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  background: transparent;
}
input:focus {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
input:-webkit-autofill {
  -webkit-text-fill-color: var(--ink);
  box-shadow: 0 0 0 1000px var(--field) inset;
}
button {
  margin-top: 1.85rem;
  min-height: 2.75rem;
  padding: .7rem 1.45rem;
  border: 0;
  border-radius: 2px;
  background: var(--button);
  color: var(--button-ink);
  font: inherit;
  letter-spacing: .04em;
  cursor: pointer;
}
button:hover { background: var(--button-hover); }
button:focus {
  outline: 2px solid var(--focus);
  outline-offset: 3px;
}
.message {
  margin: 0;
  font-family: "Iowan Old Style", Palatino, "Palatino Linotype", Georgia, serif;
  font-size: 1.45rem;
  font-weight: 500;
  line-height: 1.35;
}
@media (max-width: 40rem) {
  body { background-image: none; }
  .sheet {
    margin: 0;
    min-height: 100vh;
    border: 0;
    box-shadow: none;
    padding: 1.75rem 1.25rem 2.5rem;
  }
  button { width: 100%; }
}
</style>
</head>
<body>
<main class="sheet \x00TONE\x00">
<p class="mark">\x00MARK\x00</p>
<div class="rule"></div>
\x00BODY\x00
</main>
</body>
</html>
"""


def pick_lang(lang: str | None, accept_language: str | None) -> str:
    if lang in ("ru", "en"):
        return lang
    if accept_language:
        for part in accept_language.split(","):
            code = part.strip().split(";")[0].strip().lower()
            if code.startswith("ru"):
                return "ru"
    return "en"


def text(lang: str, key: str) -> str:
    return _TEXTS[lang if lang in _TEXTS else "en"][key]


def render_page(body: str, *, title: str, tone: str, lang: str) -> str:
    if tone not in {"tone-entry", "tone-done", "tone-stop"}:
        raise ValueError("unknown page tone")
    resolved = lang if lang in _TEXTS else "en"
    return (
        _DOCUMENT.replace("\x00LANG\x00", escape(resolved), 1)
        .replace("\x00TITLE\x00", escape(title), 1)
        .replace("\x00TONE\x00", tone, 1)
        .replace("\x00MARK\x00", escape(text(resolved, "mark")), 1)
        .replace("\x00BODY\x00", body, 1)
    )


def render_message(message: str) -> str:
    return f'<p class="message">{escape(message)}</p>'


def render_form(
    spec: FormSpec,
    *,
    path_prefix: str,
    token: str,
    csrf: str,
    shown: dict[str, str],
    lang: str,
    notice: str | None = None,
) -> str:
    resolved = lang if lang in _TEXTS else "en"
    title = spec.title_ru if resolved == "ru" else spec.title_en
    lede = spec.lede_ru if resolved == "ru" else spec.lede_en
    parts = [f"<h1>{escape(title)}</h1>"]
    if lede:
        parts.append(f'<p class="lede">{escape(lede)}</p>')
    if notice:
        parts.append(f'<p class="notice">{escape(notice)}</p>')
    readonly: list[FormField] = [f for f in spec.fields if not f.secret]
    secrets: list[FormField] = [f for f in spec.fields if f.secret]
    fields_html: list[str] = []
    if readonly:
        rows = [_readonly_field(field, shown.get(field.name, ""), lang) for field in readonly]
        fields_html.append(
            f"<fieldset><legend>{escape(text(resolved, 'already_set'))}</legend>"
            + "".join(rows)
            + f'<p class="footnote">{escape(text(resolved, "footnote"))}</p></fieldset>'
        )
    secret_rows = [_secret_field(field, lang) for field in secrets]
    fields_html.append(
        f"<fieldset><legend>{escape(text(resolved, 'secrets'))}</legend>"
        + "".join(secret_rows)
        + "</fieldset>"
    )
    action = escape(f"{path_prefix}{token}")
    parts.append(
        f'<form method="post" action="{action}" autocomplete="off">'
        f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
        + "".join(fields_html)
        + f'<button type="submit">{escape(text(resolved, "save"))}</button></form>'
    )
    return "".join(parts)


def _readonly_field(field: FormField, value: str, lang: str) -> str:
    label = field.label_ru if lang == "ru" else field.label_en
    field_id = f"field-{field.name}"
    return (
        '<div class="field">'
        f'<label for="{escape(field_id)}">'
        f'<span class="hint">{escape(label)}</span>'
        f'<span class="name">{escape(field.name)}</span>'
        "</label>"
        f'<input id="{escape(field_id)}" type="text" value="{escape(value)}" '
        'readonly spellcheck="false" tabindex="-1">'
        "</div>"
    )


def _secret_field(field: FormField, lang: str) -> str:
    label = field.label_ru if lang == "ru" else field.label_en
    field_id = f"field-{field.name}"
    return (
        '<div class="field">'
        f'<label for="{escape(field_id)}">'
        f'<span class="hint">{escape(label)}</span>'
        f'<span class="name">{escape(field.name)}</span>'
        "</label>"
        f'<input id="{escape(field_id)}" type="password" name="{escape(field.name)}" '
        f'maxlength="{field.max_length}" autocomplete="off" spellcheck="false" '
        'autocapitalize="off" autocorrect="off" required>'
        "</div>"
    )
