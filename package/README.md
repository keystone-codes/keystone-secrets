# secrets-service catalog package

This folder is a **keystonectl service package**, not the Python library. It installs a shared
`keystone-secrets serve` container with a `local-sqlite` database on a Docker volume and runs
`provision.sh` to mint one `sst_` token per consumer that opts into `secrets/v1`.

## When you need it

Use this package in a contour **without** the Keystone platform. There the platform's own
`keystone` process already acts as the secrets service (`external` binding). Do not install
`secrets-service` alongside that stack.

## Install

```bash
keystonectl service install keystone-codes/secrets-service
```

Or answer `catalog` when `keystonectl` asks for `KEYSTONE_SETUP_RESOURCE_SECRETS` while
installing a `stdio-box` provider that declares `needs: secrets` with `optional: true`.

During install you will be asked for:

- `KEYSTONE_SETUP_SERVICE_SECRETS_SERVICE_ENV_SECRETS_IDENTITY_JWKS_URL` — public JWKS URL of
  your `keystone-mcp` gateway, for example `https://<gateway>/.well-known/keystone-identity-jwks.json`.
- `KEYSTONE_SETUP_SERVICE_SECRETS_SERVICE_ENV_SECRETS_IDENTITY_ISSUER` — gateway base URL without
  a trailing slash (`KEYSTONE_MCP_BASE_URL`).

The secrets container is **not** on the `keystone-mcp-upstreams` network; use an address the
container can reach from `keystone-resources`, usually the public gateway hostname.

## Gateway requirements

`stdio-box` packages at `2.0.0` need ES256 gateway identity. Before installing consumers, set
`KEYSTONE_MCP_IDENTITY_SIGNING_KEY` on `keystone-mcp` and add the gateway service name to
`KEYSTONE_MCP_ALLOWED_HOSTS`.

## Tokens

`provision.sh` issues one strict token per consumer registry entry (`--name`) in the consumer's
`needs[].namespace`. Re-binding the same consumer replaces the previous token (`--replace`).

To revoke manually:

```bash
docker exec secrets-service-server keystone-secrets tokens list
docker exec secrets-service-server keystone-secrets tokens revoke <id>
```

## Backup

Keep both the Docker volume `ks-pkg-secrets-service-data` **and** the generated
`SECRETS_MASTER_KEY` from `.keystonectl`. Either alone is not enough to recover encrypted values.

## Audit

```bash
docker exec secrets-service-server keystone-secrets audit purge --days N
```