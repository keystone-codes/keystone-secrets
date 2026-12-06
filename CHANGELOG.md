# Changelog

## [0.3.0] - Unreleased

### Added

- Catalog package `secrets-service` 1.0.0 (`package/`).
- `ValueKeeper` / `LocalKeeper` and `VaultKeeper` (HashiCorp Vault KV v2, AppRole): metadata stays in Postgres or SQLite; values can live in Vault.
- `factory.open_store("vault", …)` and CLI `--backend vault`.
- Optional dependency `[vault]` (`httpx`) and Docker image sync with `--extra vault`.
- Conformance hooks `master_key_seals_values` and `rekey_is_noop`.

### Changed

- Library version is 0.3.0 (release after `v0.2.0` is tagged).

## [0.2.0] - 2026-12-05

### Added

- `local-sqlite` backend: one file created mode 0600, WAL after migration, forward-only migrations with a backup, and refusal to open a database newer than this library.
- `SecretStore.update_public`, `SecretStore.bind_roles`, and `use(..., on_behalf_verified=)`.
- Backend operations `purge_audit` and `record_denied` on both local backends, and `LocalPostgresStore.pool`.
- `keystone_secrets.factory.open_store`.
- CLI `--backend`, `--db`, `SECRETS_BACKEND`, `SECRETS_SQLITE_PATH`, and `audit purge --days N`.
- Protocol v1 request bodies for bindings, resolve, public updates, and role replacement. `GET /v1/health` accepts any valid token.
- Protocol server: `wire`, `ProtocolCore`, `sst_` service tokens, ES256 checks of `X-Keystone-Identity`, a Starlette app, `keystone-secrets serve`, and `tokens issue|list|revoke`. `GET /healthz` answers without a token.
- `keystone_secrets.forms`: one-time form links (`SqliteFormLinks`, `PostgresFormLinks`), ru/en HTML page, `FormHandler` with CSRF, Origin/Host guards, rate limit, and `issued_for` binding.
- `RemoteHttpStore` (`remote-http` optional extra) and `factory.open_store(..., url=, token=)` for protocol v1 over HTTP with `sst_` tokens and per-call `identity=`.
- `StoreUnavailable`, `PermissionDenied.code`, and `Health.library_version` (also in `docs/protocol-v1.yaml`).
- Conformance hook `store_as(caller)` for token-scoped tests; Docker image `ghcr.io/keystone-codes/keystone-secrets` (non-root, `tini`, `wget` health check).

### Changed

- `put(public=None)` keeps the current public fields. `public={}` clears them.
- Library version is 0.2.0. Tag `v0.2.0` is on that release.

## [0.1.0] - 2026-11-26

### Added

- `SecretStore` protocol, domain models, and shared errors.
- AES-256-GCM sealing with HKDF labels for keystone-secrets (ported from stdio-box).
- `local-postgres` backend with schema constants, audit log, `rekey`, and `needs_reentry`.
- OpenAPI 3.1 description `docs/protocol-v1.yaml`.
- `SecretStoreConformance` test suite and `keystone-secrets` CLI (`put`, `rekey`, `schema install`).
- CI workflow with Postgres 16 service.