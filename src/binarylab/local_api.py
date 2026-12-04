"""Loopback HTTP views of verified results."""

import sqlite3
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from jinja2 import TemplateError

from ._job_evidence import digest
from ._job_types import Code, JobError, canonical_run
from .errors import IngestError
from .job_store import JobStore
from .reporting import (
    SERVED_CSP,
    ReportError,
    html_export,
    list_runs,
    lookup,
    published,
)

_SECURITY_HEADERS = {"Content-Security-Policy": SERVED_CSP, "X-Content-Type-Options": "nosniff",
                     "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
_RESULT_STATUS = {"QUEUED": 409, "RUNNING": 409, "REJECTED": 410, "FAILED": 410, "TIMEOUT": 410}


def create_app(repository: Path, *, port: int = 8765) -> FastAPI:
    app = FastAPI(title="BinaryLab", docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    allowed = {b"127.0.0.1", f"127.0.0.1:{port}".encode("ascii")}

    @app.middleware("http")
    async def secure_headers(request: Request, next_handler):
        hosts = [value for name, value in request.scope["headers"] if name == b"host"]
        if len(hosts) != 1 or hosts[0] not in allowed:
            return JSONResponse({"detail": "INVALID_HOST"}, status_code=400, headers=_SECURITY_HEADERS)
        response = await next_handler(request)
        response.headers.update(_SECURITY_HEADERS)
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, _error):
        return JSONResponse({"detail": "INVALID_REQUEST"}, status_code=422)

    @app.exception_handler(ReportError)
    async def report_error(_request, error):
        status = 404 if str(error) == "RUN_NOT_FOUND" else 422
        return JSONResponse({"detail": str(error)}, status_code=status)

    @app.exception_handler(JobError)
    async def job_error(_request, error):
        status = {Code.INVALID_RUN_ID: 422, Code.RESULT_CORRUPT: 409, Code.RESULT_UNAVAILABLE: 409,
                  Code.RESULT_FAILED: 410, Code.RESULT_TIMEOUT: 410, Code.RESULT_REJECTED: 410,
                  Code.EXPORT_LIMIT: 413}.get(error.code, 503)
        return JSONResponse({"detail": error.code}, status_code=status)

    @app.exception_handler(IngestError)
    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(OSError)
    async def unavailable(_request, _error):
        return JSONResponse({"detail": "STORE_UNAVAILABLE"}, status_code=503)

    def read_store():
        return JobStore(repository, read_only=True)

    def no_query_parameters(request: Request):
        if request.query_params:
            raise HTTPException(422, "INVALID_QUERY")

    @app.get("/healthz")
    def health(request: Request):
        no_query_parameters(request)
        return {"status": "ok"}

    @app.get("/v1/runs")
    def runs(request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 25,
             offset: Annotated[int, Query(ge=0, le=10_000)] = 0):
        keys = [key for key, _ in request.query_params.multi_items()]
        if len(keys) != len(set(keys)) or set(keys) - {"limit", "offset"}:
            raise HTTPException(422, "INVALID_QUERY")
        return list_runs(read_store(), limit, offset)

    def require_published(run_id, request):
        no_query_parameters(request)
        canonical_run(run_id)
        store = read_store()
        row = lookup(store, run_id)
        state = row["status"]
        if state in _RESULT_STATUS:
            raise HTTPException(_RESULT_STATUS[state], state)
        return published(store, run_id)

    @app.get("/v1/runs/{run_id}")
    def result(run_id: str, request: Request):
        recorded = require_published(run_id, request)
        return {"run": recorded.run, "manifest": recorded.manifest,
                "feature_payload_sha256": recorded.features["payload_sha256"]}

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def html_report(run_id: str, request: Request):
        recorded = require_published(run_id, request)
        try:
            raw = html_export(recorded)
        except (TemplateError, ValueError, KeyError, TypeError) as error:
            if isinstance(error, JobError):
                raise
            raise HTTPException(503, "REPORT_UNAVAILABLE") from None
        return HTMLResponse(raw, headers={"X-Content-SHA256": digest(raw)})

    return app


def serve(repository: Path, host: str, port: int) -> None:
    if host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535:
        raise ReportError("INVALID_BIND")
    import uvicorn

    uvicorn.run(create_app(repository, port=port), host=host, port=port, workers=1, reload=False,
                proxy_headers=False, server_header=False, access_log=False, log_level="warning",
                limit_concurrency=8)
