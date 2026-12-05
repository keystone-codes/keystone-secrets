# keystone-secrets

Small Python library that gives every Keystone service one way to store credentials:
write metadata, bind secrets to people and roles, and **use** them — the only operation
that returns decrypted values, with purpose logging and caller permission checks.

## Model

- **SecretRef** — namespace, scope (`platform`, `client`, `project`, …), `scope_id`, and name.
  String form `ref.key()` is used in audit rows and in the registry (URL-encoded segments).
- **Bindings** — `user:<sub>`, `role:<name>` (ordered by `position`), or `default` per namespace.
  `bind_roles` replaces every role binding in one shot and leaves `user:` and `default` in place.
- **resolve** — user binding, then first matching role by position, then default.
- **SecretMeta** — version, `ready` / `needs_reentry`, and non-secret `public` fields; never values.
- **update_public** — replace `public` without opening the value or bumping `version`.
- **use(..., on_behalf_verified=)** — the store writes the flag into the audit row. It trusts the
  caller; the caller decides whether the person was checked. A flag with no person is stored as false.

Values are available only through **`use(ref, purpose=…, caller=…)`**. The store checks
`caller.allows(namespace, "use")`; denial writes a `denied` audit event with `code=permission`.

`put(public=None)` leaves the current public object as it is (a new secret starts as `{}`).
Pass `public={}` to clear it.

### No `use()` cache

Every read of a value leaves the store and writes an audit row. There is no short-lived cache.
`audit purge` is what keeps the log from growing without bound.

## local-postgres

Postgres backend with DDL exported as Python constants (`SCHEMA_V1`, `DROP_V1`) for consumer
migrations (e.g. Keystone `0007`).

```python
from keystone_secrets.backends.local_postgres import LocalPostgresStore, install_schema

store = await LocalPostgresStore.open(
    master_key=os.environ["KEYSTONE_SECRETS_KEY"],
    dsn=os.environ["SECRETS_DATABASE_URL"],
)
meta = await store.put(ref, {"token": "…"}, actor=Actor(service="keystone"))
fields = await store.use(ref, purpose="webhook", caller=caller, on_behalf_of=None)
await store.close()
```

## local-sqlite

One database file for `stdio-box` and for a secrets service that has no Postgres. The file is
created mode `0600`. WAL is turned on only after migrations accept the schema. A non-empty
database is copied beside the file before a migration, and at most three copies are kept.
Opening a database newer than this library fails and does not change the file.

```python
from keystone_secrets.backends.local_sqlite import LocalSqliteStore

store = await LocalSqliteStore.open(
    master_key=os.environ["KEYSTONE_SECRETS_KEY"],
    path=os.environ["SECRETS_SQLITE_PATH"],
)
```

## One-time forms

Secrets can be entered on a one-time web page instead of chat. The logic lives in
`keystone_secrets.forms` (no web framework dependency): the hosting service maps HTTP to
`FormRequest` / `FormResponse`.

- **Links** — only `sha256(token)` is stored; default TTL 15 minutes; the fifth failed
  submission extinguishes the link; a new link for the same `target` extinguishes older live ones.
- **`issued_for`** — when set, only that viewer id may open the link; anyone else gets the
  same `404` as a dead link.
- **`context`** — open JSON for the service (shown fields, bindings); must not contain secret
  field names (validated with `reject_detail`).
- **Table** — `secret_form_links` lives in the **service** database (not in the secret store
  schema). Install with `FORM_LINKS_SQLITE` / `FORM_LINKS_POSTGRES` or `install_form_links_schema`
  (Postgres). SQLite: `SqliteFormLinks.open(path)` creates the table and sets the file to `0600`.
- **CSRF** — `form_csrf_key(KEYSTONE_SECRETS_KEY)` or `form_csrf_key(None)` for a random
  32-byte key per process when no master key exists (restart between GET and POST invalidates CSRF).

```python
from starlette.requests import Request
from starlette.responses import HTMLResponse

from keystone_secrets.forms import FormHandler, FormRequest, SqliteFormLinks, form_csrf_key

MAX = 16 * 1024


async def read_body(request: Request) -> bytes:
    buf = bytearray()
    async for chunk in request.stream():
        room = (MAX + 1) - len(buf)
        if room <= 0:
            break
        if len(chunk) <= room:
            buf.extend(chunk)
        else:
            buf.extend(chunk[:room])
            break
    return bytes(buf)


# links = await SqliteFormLinks.open("service.sqlite3")
# handler = FormHandler(links=links, specs=SPECS, csrf_key=form_csrf_key(key), ...)


async def form_route(request: Request, token: str):
    body = await read_body(request)
    headers = {k.decode().lower(): v.decode() for k, v in request.headers.raw}
    cookies = {k: v for k, v in request.cookies.items()}
    form_req = FormRequest(request.method, headers, cookies, body)
    form_resp = await handler.handle(token, form_req, viewer=None, shown={}, save=my_save)
    return HTMLResponse(
        form_resp.html, status_code=form_resp.status, headers=dict(form_resp.headers)
    )
```

## Operations that are not part of the protocol

`rekey`, `purge_audit`, and `record_denied` run on the host that holds the database. They are
not HTTP routes: a network client must not rotate the master key, delete audit history, or
forge a `denied` row. `record_denied` exists so a layer above the store (the protocol server)
can still leave an audit row when it refuses a call the store itself does not authorize.

### Master key

Set **`KEYSTONE_SECRETS_KEY`** to at least **32 UTF-8 bytes**. Without the correct key,
existing ciphertext stays sealed (`needs_reentry`). Keep the key **off the database host**
and separate from backups of the DB — same practice as stdio-box: losing the key means
re-entering secrets.

## CLI

| Command | Purpose |
|---------|---------|
| `keystone-secrets put …` | Write fields from `--from-file` JSON or `--value-file` (mode `600`, owned by you) |
| `keystone-secrets rekey --old-key-file …` | Re-seal with a new master key |
| `keystone-secrets schema install` | Apply the schema when it is absent |
| `keystone-secrets audit purge --days N` | Delete audit rows older than N days (`N` ≥ 1) and print `deleted=<n>` |

`--backend local-postgres|local-sqlite` selects the store (default: `SECRETS_BACKEND`, or
`local-postgres` when that is unset). `--db` / `SECRETS_SQLITE_PATH` is the SQLite file.
`--database-url` / `SECRETS_DATABASE_URL` is the Postgres URL. The master key is
`KEYSTONE_SECRETS_KEY` or `--key-file`.

Exit codes: `0` ok, `1` store error, `2` usage, `3` rekey with unreadable rows. The CLI does
not print keys or secret values.

## Versions

| Version | Delivered |
|---------|-----------|
| **0.1.0** | Protocol models, crypto, `local-postgres`, OpenAPI v1 doc, conformance suite, CLI |
| **0.2.0** | `local-sqlite`, `update_public`, `bind_roles`, `on_behalf_verified`, `purge_audit`, server, `remote-http`, forms |
| 0.3.0 | `vault` |

The 0.2.0 tag is cut after the server, forms, and HTTP client land. HTTP API shape:
[`docs/protocol-v1.yaml`](docs/protocol-v1.yaml).

## Origin

`crypto.py` and audit detail checking are derived from [stdio-box](https://github.com/keystone-codes/stdio-box)
(Apache-2.0); see `NOTICE`.
