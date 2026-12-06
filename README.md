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

## remote-http

For a service without its own secret file (for example `stdio-box` with shared storage),
`RemoteHttpStore` speaks protocol v1 to a running secrets service. The service URL has **no**
`/v1` suffix; Keystone mounts the core under `/api/secrets`.

```python
from keystone_secrets.backends.remote_http import RemoteHttpStore

store = RemoteHttpStore(
    os.environ["SECRETS_URL"],
    os.environ["SECRETS_TOKEN"],
)
meta = await store.put(ref, {"token": "…"}, actor=Actor(service="my-svc"))
fields = await store.use(
    ref,
    purpose="sync",
    caller=caller,
    on_behalf_of="ann@example.com",
    identity=gateway_attestation,
)
await store.close()
```

Pass `identity=` on each call when the gateway forwards an ES256 attestation; it is sent as
`X-Keystone-Identity` (override the header name with `identity_header=`). The client never
sends `on_behalf_verified`; the server decides whether the person was verified.

Errors match the local backends where possible: `InvalidFields`, `SecretNotFound`,
`PermissionDenied` (check `.code` for `permission`, `identity_unverified`, `identity_mismatch`,
or `no_token`), `SecretInUse`, `SecretUnreadable`. Timeouts, connection loss, HTTP `5xx`, and
unknown error codes raise `StoreUnavailable`.

Reads (`GET`, `resolve`) retry once on a transport error. `use` retries once only on
`ConnectError` / `ConnectTimeout` before the request is sent; writes do not retry. The default
timeout is five seconds per request. `open_store("remote-http", url=…, token=…)` opens the same
client (no master key).

## vault (0.3.0)

When `SECRETS_BACKEND=vault`, secret **values** live in HashiCorp Vault KV v2 (AppRole login).
Bindings, versions, audit, and `public` fields stay in Postgres or SQLite like any local backend.
The master key is still required (audit person hashing, form CSRF, key check). Changing the value
backend does **not** migrate existing ciphertext: re-enter secrets manually.

Environment (see also the Docker image section):

| Variable | Meaning |
|----------|---------|
| `VAULT_ADDR` | Vault base URL |
| `VAULT_ROLE_ID` | AppRole role id |
| `VAULT_SECRET_ID_FILE` | File mode `600` with the AppRole secret id |
| `VAULT_MOUNT` | KV mount (default `secret`) |

KV path under `<mount>/data/…`: namespace is always two segments (a single segment is padded
with `_`, e.g. `keystone` → `keystone/_`); then scope, then `scope_id` (`-` when empty).
Project `scope_id` values such as `A/p1` become two path segments (`A` and `p1`), not `%2F`.
Examples: `keystone/_/project/A/p1/integrations.telegram.bot_token`,
`stdio-box/atlassian/platform/-/work-account`.

Vault policy (replace `<mount>` with your mount, default `secret`):

```
path "<mount>/data/*" {
  capabilities = ["create", "read", "update"]
}
path "<mount>/metadata/*" {
  capabilities = ["read", "delete", "list"]
}
```

Install with `pip install 'keystone-secrets[vault]'` or `uv sync --extra vault`.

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
not print keys or secret values. `serve` and `tokens` are described under Secrets service.

## Secrets service

`keystone-secrets serve` is a separate process for a contour that does not run `keystone`.
It speaks protocol v1. The same core can be embedded in another ASGI application; the
Starlette wrapper is only one caller.

```bash
keystone-secrets --backend local-sqlite --db /var/lib/secrets/secrets.sqlite3 schema install
keystone-secrets --backend local-sqlite --db /var/lib/secrets/secrets.sqlite3 \
  tokens issue --name stdio-box --ns stdio-box --grant write,read-meta,bind,use,audit \
  --out /var/lib/secrets/stdio-box.token
SECRETS_KEY_FILE=/var/lib/secrets/master.key \
  keystone-secrets --backend local-sqlite --db /var/lib/secrets/secrets.sqlite3 \
  serve --listen 0.0.0.0:8080
```

The master key for `serve` comes from exactly one place: `--key-file` / `SECRETS_KEY_FILE`
(mode `600`, owned by you) or `--key-env <NAME>` / `SECRETS_KEY_ENV`. The named variable is
what a catalog installer can pass without putting a key file on disk. `serve` does not read
`KEYSTONE_SECRETS_KEY`. A key taken from the environment is visible in `docker inspect` of
the container; the process logs a warning when that path is used.

| Variable | Role |
|---|---|
| `SECRETS_KEY_FILE` | Master key file for `serve` |
| `SECRETS_KEY_ENV` | Name of the variable that holds the master key for `serve` |
| `SECRETS_BACKEND` | `local-postgres` (default), `local-sqlite`, or `vault` |
| `SECRETS_SQLITE_PATH` | SQLite file (`--db`) |
| `SECRETS_DATABASE_URL` | Postgres URL |
| `VAULT_ADDR` | Vault URL when `SECRETS_BACKEND=vault` |
| `VAULT_ROLE_ID` | AppRole role id |
| `VAULT_SECRET_ID_FILE` | AppRole secret id file (mode `600`) |
| `VAULT_MOUNT` | KV mount (default `secret`) |
| `SECRETS_IDENTITY_JWKS_URL` | Gateway JWKS. Set together with the issuer, or leave both unset |
| `SECRETS_IDENTITY_ISSUER` | Expected `iss`, compared with one trailing slash stripped |

Tokens are issued on the host that holds the database. `tokens issue` writes the token once,
into a new mode `600` file, and prints only `id=`, the name, and `require_identity`. The
default is strict: a call that names a person (an `X-Keystone-Identity` header, `on_behalf_of`,
or `sub` on `resolve` / `use`) needs an ES256 attestation. `--allow-unverified-identity` is
the explicit exception for a caller that cannot present one; the command warns that the token
accepts an unverified person. `--name` is the default audience. It must be the gateway registry
entry name when that service forwards the gateway attestation unchanged, because the attestation
`aud` is that name. Repeat `--audience` to trust a different `aud`. `--replace` revokes every
live token of the same name and issues the new one in one transaction. `tokens list` shows
metadata only. `tokens revoke <id>` returns `0` when it revokes a live token and `1` otherwise.
These commands do not need the master key.

`GET /healthz` is for a container health check. It needs no token and returns `{"status":"ok"}`
or `{"status":"unavailable"}`. `GET /v1/health` is the protocol health document: any live `sst_`
token is enough, and the body includes the key, backend, and `library_version` fields.

## Container image

Catalog package: `package/`, git tag `secrets-service/vX.Y.Z`.

`ghcr.io/keystone-codes/keystone-secrets` runs as uid `10001`, keeps SQLite data on a `0700`
`/data` volume, and defaults to `SECRETS_BACKEND=local-sqlite` with
`SECRETS_SQLITE_PATH=/data/secrets.sqlite3`. The master key file is **required**:
`SECRETS_KEY_FILE` must point at a mode-`600` file **owned by uid `10001`** inside the
container (bind-mount a host file only after `chown 10001` or copy it in). Without
`SECRETS_KEY_FILE`, `serve` exits with a non-zero status. Health checks call
`GET /healthz` with `wget`.

The entrypoint is `keystone-secrets`, so the same image issues tokens:

```bash
docker run --rm -v secrets-data:/data -e SECRETS_KEY_FILE=/run/secrets/key \
  -v /path/to/master.key:/run/secrets/key:ro \
  ghcr.io/keystone-codes/keystone-secrets \
  tokens issue --name my-svc --ns my-svc --grant use --out /data/my-svc.token
```

### Embedding the core

`ProtocolCore` does not import a web framework. Pass the raw request path with percent-encoding
still in place. An ASGI server decodes `%2F` in `scope["path"]`, which splits a namespace such
as `stdio-box/atlassian` into extra segments. Read `scope["raw_path"]` (drop a mount prefix such
as `/api/secrets` first) and let the core unquote each segment.

```python
from keystone_secrets.server.core import CoreRequest, ProtocolCore

response = await core.handle(
    CoreRequest(
        method=request.method,
        raw_path=raw_path_from_v1,  # scope["raw_path"], not the decoded path
        query=query_without_question_mark,
        headers=headers_lowercased,
        body=body,
    )
)
```

`response.status` is the HTTP status. `response.body` is JSON, or `None` for `204`.
Field values appear only in a successful `use` body.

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
