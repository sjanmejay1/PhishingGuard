"""REST endpoints."""

from __future__ import annotations

import asyncio
import logging
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from starlette.datastructures import UploadFile

from .. import __version__
from ..analysis.parser import EmailParseError
from ..models import AnalysisReport, ProvidersResponse, RawAnalysisRequest
from .security import rate_limit, require_api_key

log = logging.getLogger("phishanalyzer.api")
router = APIRouter(prefix="/api/v1")
QUEUE_WAIT_SECONDS = 30.0


@router.get("/health", tags=["meta"])
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/providers", response_model=ProvidersResponse, dependencies=[Depends(require_api_key)], tags=["meta"])
async def providers(request: Request) -> ProvidersResponse:
    settings = request.app.state.settings
    return ProvidersResponse(
        providers=request.app.state.intel.statuses(),
        dns_checks=settings.dns_checks,
        online_lookups=settings.intel_online_lookups,
        max_email_bytes=settings.max_email_bytes,
    )


@router.post(
    "/analyze",
    response_model=AnalysisReport,
    dependencies=[Depends(require_api_key), Depends(rate_limit)],
    tags=["analysis"],
    summary="Analyze an uploaded .eml file (multipart/form-data, field 'file')",
)
async def analyze_upload(request: Request) -> AnalysisReport:
    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Use multipart/form-data with a 'file' field.")
    max_bytes: int = request.app.state.settings.max_email_bytes
    form = await request.form(max_files=1, max_fields=4, max_part_size=64 * 1024)
    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "No file was uploaded (expected field 'file').")
        data = await upload.read(max_bytes + 1)
    finally:
        await form.close()
    if len(data) > max_bytes:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The email exceeds the maximum allowed size.")
    return await _run_analysis(request, data)


@router.post(
    "/analyze/raw",
    response_model=AnalysisReport,
    dependencies=[Depends(require_api_key), Depends(rate_limit)],
    tags=["analysis"],
    summary="Analyze raw email source sent as JSON {\"raw\": \"...\"}",
)
async def analyze_raw(request: Request, payload: RawAnalysisRequest) -> AnalysisReport:
    data = payload.raw.encode("utf-8", errors="replace")
    if len(data) > request.app.state.settings.max_email_bytes:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The email exceeds the maximum allowed size.")
    return await _run_analysis(request, data)


async def _run_analysis(request: Request, data: bytes) -> AnalysisReport:
    state = request.app.state
    semaphore: asyncio.Semaphore = state.semaphore
    try:
        await asyncio.wait_for(semaphore.acquire(), timeout=QUEUE_WAIT_SECONDS)
    except TimeoutError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "The analyzer is busy. Please retry shortly.") from None
    started = time.perf_counter()
    request_id = request.scope.get("state", {}).get("request_id", "-")
    try:
        report = await asyncio.wait_for(state.analyzer.analyze(data), timeout=state.settings.analysis_timeout_seconds)
    except EmailParseError as exc:
        # Messages of EmailParseError are fixed strings written by us, safe to return.
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    except TimeoutError:
        log.warning("analysis timeout request_id=%s size=%d", request_id, len(data))
        raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT, "Analysis took too long and was stopped.") from None
    finally:
        semaphore.release()
    # Log metadata only — never message content, addresses or URLs.
    log.info("analysis request_id=%s size=%d verdict=%s score=%d findings=%d duration_ms=%d",
             request_id, len(data), report.verdict.level, report.verdict.score, len(report.findings),
             int((time.perf_counter() - started) * 1000))
    return report
