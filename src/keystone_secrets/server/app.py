"""Starlette wrapper around ProtocolCore. The only module that imports Starlette."""

from __future__ import annotations

import logging

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from keystone_secrets.server.core import CoreRequest, CoreResponse, ProtocolCore

_LOG = logging.getLogger("keystone_secrets.server")
_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]


def create_app(core: ProtocolCore) -> Starlette:
    async def v1(request: Request) -> Response:
        body = await _read_body(request, core.max_body)
        raw_path = _raw_path(request)
        query = _query(request)
        headers = _headers(request)
        response = await core.handle(
            CoreRequest(
                method=request.method,
                raw_path=raw_path,
                query=query,
                headers=headers,
                body=body,
            )
        )
        return _to_response(response)

    async def healthz(_request: Request) -> Response:
        response = await core.health_probe()
        _LOG.info("GET /healthz %s -", response.status)
        return _to_response(response)

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/v1/{rest:path}", v1, methods=_METHODS),
        ]
    )


def run_server(app: object, host: str, port: int) -> None:
    uvicorn.run(
        app,
        host=host,
        port=port,
        proxy_headers=False,
        server_header=False,
        access_log=False,
    )


async def _read_body(request: Request, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            # Hand the core a body one byte over the limit and drop the rest.
            return b"x" * (limit + 1)
        chunks.append(chunk)
    return b"".join(chunks)


def _raw_path(request: Request) -> str:
    raw = request.scope.get("raw_path", b"")
    if isinstance(raw, str):
        path = raw
    else:
        path = bytes(raw).decode("utf-8", "surrogateescape")
    if not path:
        path = str(request.scope.get("path", ""))
    return path.split("?", 1)[0]


def _query(request: Request) -> str:
    raw = request.scope.get("query_string", b"")
    if isinstance(raw, str):
        return raw
    return bytes(raw).decode("utf-8", "surrogateescape")


def _headers(request: Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in request.scope.get("headers", []):
        headers[bytes(key).decode("latin-1").lower()] = bytes(value).decode("latin-1")
    return headers


def _to_response(response: CoreResponse) -> Response:
    if response.body is None:
        return Response(status_code=response.status)
    return JSONResponse(response.body, status_code=response.status)
