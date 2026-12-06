# ghcr.io/astral-sh/uv:python3.12-bookworm-slim (uv 0.9.30)
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim@sha256:e5b65587bce7de595f299855d7385fe7fca39b8a74baa261ba1b7147afa78e58 AS builder

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=0

WORKDIR /opt/keystone-secrets

COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra server --extra postgres --extra vault

# python:3.12-slim-bookworm
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini wget \
    && apt-get install -y --only-upgrade apt libssl3 openssl \
        libpam-modules libpam-modules-bin libpam0g libpam-runtime libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 secrets \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin secrets \
    && install -d -o 10001 -g 10001 -m 0700 /data

COPY --from=builder /opt/keystone-secrets/.venv /opt/keystone-secrets/.venv
COPY LICENSE NOTICE /licenses/keystone-secrets/

ENV PATH="/opt/keystone-secrets/.venv/bin:$PATH" PYTHONUNBUFFERED=1 \
    SECRETS_BACKEND=local-sqlite SECRETS_SQLITE_PATH=/data/secrets.sqlite3

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["wget", "-qO-", "http://127.0.0.1:8080/healthz"]

LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/keystone-codes/keystone-secrets"

ENTRYPOINT ["/usr/bin/tini", "--", "keystone-secrets"]
CMD ["serve", "--listen", "0.0.0.0:8080"]